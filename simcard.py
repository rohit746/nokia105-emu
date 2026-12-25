"""Cards for the SIM interface (sim.py). Everything on them is made up: the
subscriber is in the test network 001 01, which no operator has, and nobody
gets the numbers: 555 01xx, and +1 555, an area that there isn't.

  Card       what --sim-card puts in: a whole GSM card, as GSM 11.11 (3GPP
             51.011) and, for its menu, GSM 11.14 (3GPP 51.014) have it: files, PINs,
             a phone book, short messages, a small toolkit and an algorithm to
             prove who it is
  TestCard   the smallest card that answers, for the driver: a master file, and
             nothing in it (tools/drivers.py)

Both speak the protocol T=0 of ISO 7816-3, one byte at a time (T0): the phone
sends 5 bytes: class, instruction, P1, P2, length. The card sends the
instruction back and gets, or gives, that many bytes of data, and ends with
two bytes of status. Or it sends the status at once.

The PIN is 1234 and the PUK 12345678; the PIN2 is 5678 and the PUK2 87654321.
"""
import hashlib
import hmac
import json
from typing import NamedTuple

import records

SELECT, STATUS, GET_RESPONSE = 0xa4, 0xf2, 0xc0
READ_BINARY, UPDATE_BINARY, READ_RECORD, UPDATE_RECORD, SEEK = 0xb0, 0xd6, 0xb2, 0xdc, 0xa2
VERIFY, CHANGE, DISABLE, ENABLE, UNBLOCK = 0x20, 0x24, 0x26, 0x28, 0x2c
INVALIDATE, REHABILITATE, RUN_ALGORITHM, SLEEP = 0x04, 0x44, 0x88, 0xfa
TERMINAL_PROFILE, ENVELOPE, FETCH, TERMINAL_RESPONSE = 0x10, 0xc2, 0x12, 0x14
INSTRUCTIONS = {
    SELECT: "SELECT", STATUS: "STATUS", GET_RESPONSE: "GET RESPONSE", READ_BINARY: "READ BINARY",
    UPDATE_BINARY: "UPDATE BINARY", READ_RECORD: "READ RECORD", UPDATE_RECORD: "UPDATE RECORD", SEEK: "SEEK",
    VERIFY: "VERIFY CHV", CHANGE: "CHANGE CHV", DISABLE: "DISABLE CHV", ENABLE: "ENABLE CHV",
    UNBLOCK: "UNBLOCK CHV", INVALIDATE: "INVALIDATE", REHABILITATE: "REHABILITATE",
    RUN_ALGORITHM: "RUN GSM ALGORITHM", SLEEP: "SLEEP", TERMINAL_PROFILE: "TERMINAL PROFILE", ENVELOPE: "ENVELOPE",
    FETCH: "FETCH", TERMINAL_RESPONSE: "TERMINAL RESPONSE"}
GSM_CLASS = 0xa0
FAST = 0x94             # 512 periods for 8 bits: ISO 7816-3, TA1
MASTER_FILE = b"\x3f\x00"
# TS: direct convention; T0: no interface bytes, so 372 clocks a bit stay, and 4
# bytes that say what the card is
ANSWER_TO_RESET = b"\x3b\x04TEST"
# the status of a directory, GSM 11.11 9.2.1: 0 bytes free, file 3F00, a master
# file, 9 more bytes: a clock that may stop, no directories, no files, no PINs
MASTER_FILE_STATUS = bytes([0, 0, 0, 0, *MASTER_FILE, 1, 0, 0, 0, 0, 0, 9, 1, 0, 0, 0, 0, 0, 0, 0, 0])


class T0:
    """The protocol: takes a command byte by byte, for answer() to answer."""
    TAKES_DATA = frozenset()
    ANSWER_TO_RESET = ANSWER_TO_RESET

    def __init__(self, inverse=False, fast=False):
        self.inverse = inverse
        self.fast = fast            # it offers a faster rate, and the phone may ask for it first
        self.asked = None
        self.commands = []          # those that came: (header, data)
        self.resets = 0
        self.header, self.data = b"", None
        self.response = b""

    def reset(self):
        self.resets += 1
        self.header, self.data, self.response = b"", None, b""
        answer = b"\x3f" + self.ANSWER_TO_RESET[1:] if self.inverse else self.ANSWER_TO_RESET
        self.asked = b""
        return answer if not self.fast else answer[:1] + bytes([answer[1] | 0x10, FAST]) + answer[2:]

    def takes(self, header):
        """How many bytes of data follow for the card."""
        return header[4] if header[1] in self.TAKES_DATA else 0

    def receive(self, byte):
        if self.fast and self.asked is not None and (self.asked or byte == 0xff):
            self.asked += bytes([byte])     # FF, what, the rate and a sum: the same back is a yes
            if len(self.asked) < 4:
                return b""
            asked, self.asked = self.asked, None
            return asked
        if self.data is None:
            self.header += bytes([byte])
            if len(self.header) < 5:
                return b""
            if self.takes(self.header):
                self.data = b""
                return self.header[1:2]
        else:
            self.data += bytes([byte])
            if len(self.data) < self.header[4]:
                return b""
        header, data = self.header, self.data or b""
        self.header, self.data = b"", None
        self.commands.append((header, data))
        return self.answer(header, data)


class TestCard(T0):
    """It has one directory, the master file 3F00, whose status says that
    nothing is in it; it answers other files as not there and other commands
    as unknown, so the phone finds no subscriber on it."""
    TAKES_DATA = frozenset({SELECT})

    def answer(self, header, data):
        instruction, length = header[1], header[4]
        if instruction == SELECT:
            if data != MASTER_FILE:
                return b"\x94\x04"              # no such file
            self.response = MASTER_FILE_STATUS
            return bytes([0x9f, len(self.response)])
        if instruction == STATUS:
            self.response = MASTER_FILE_STATUS
        if instruction in (STATUS, GET_RESPONSE) and length <= len(self.response):
            return bytes([instruction]) + self.response[:length] + b"\x90\x00"
        if instruction in (STATUS, GET_RESPONSE):
            return bytes([0x67, len(self.response)])    # wrong length
        return b"\x6d\x00"                      # no such instruction


# who the card is

class Subscriber(NamedTuple):
    """A subscriber, as the card and the network both know them. The network
    sends 16 random bytes, and only who has the key gives the same answer:
    both sides call authenticate()."""
    imsi: str
    key: bytes

    def authenticate(self, challenge):
        """(SRES, Kc): the 4 bytes to answer with, and the 8 of the key for the
        air. A made-up algorithm, as each operator has one of its own (A3, A8)."""
        if len(challenge) != 16:
            raise ValueError("a challenge has 16 bytes")
        made = hmac.digest(self.key, challenge, hashlib.sha256)
        return made[:4], made[4:12]


SUBSCRIBER = Subscriber("001010000000001", b"a made-up key!!!")
NETWORK = bytes.fromhex("00f110")       # 001 01, as 3GPP 24.008 packs it
CARD_NUMBER = "89001010000000000018"    # 89 for telecoms, then no country's code; the last digit is a sum
OWN_NUMBER, CENTRE = "+15550100100", "+15550100199"
CONTACTS = (("Asha Made-Up", "+15550100101"), ("Ben Made-Up", "+15550100102"), ("आशा", "+15550100103"),
            ("Chitra Test", "5550104"))
INBOX = (("+15550100101", "Hello from the SIM card. All of this is made up."),
         ("+15550100102", "A second message, not read yet."))


# files

ALWAYS, PIN, PIN2, ADMIN, NEVER = 0, 1, 2, 4, 15        # who may: GSM 11.11 9.3
DIRECTORY, TRANSPARENT, LINEAR, CYCLIC = None, 0, 1, 3  # what a file is made of


class File:
    """An elementary file: its bytes, in records unless it is transparent."""

    def __init__(self, data, structure=TRANSPARENT, record=0, read=PIN, update=PIN, invalidate=ADMIN,
                 rehabilitate=ADMIN):
        self.data = bytearray(data)
        self.structure, self.record = structure, record
        self.access = dict(read=read, update=update, invalidate=invalidate, rehabilitate=rehabilitate)
        self.valid = True

    @property
    def count(self):
        return len(self.data) // self.record

    def place(self, number):
        """Where a record is, by its number from 1."""
        return slice((number - 1) * self.record, number * self.record)

    def status(self, name):
        access = self.access
        return bytes([0, 0, *len(self.data).to_bytes(2, "big"), *name, 4, 0,
                      access["read"] << 4 | access["update"], NEVER << 4 | NEVER,
                      access["rehabilitate"] << 4 | access["invalidate"], self.valid, 2, self.structure, self.record])


def binary(text, **access):
    return File(bytes.fromhex(text), **access)


def recorded(items, count, structure=LINEAR, size=0, empty=0xff, **access):
    """A file with these records, and empty ones up to count."""
    size = size or len(items[0])
    return File(b"".join(items) + bytes([empty]) * size * (count - len(items)), structure, size, **access)


NAME_SIZE = 18              # and 14 bytes more: the number


def padded(data, size):
    if len(data) > size:
        raise ValueError(f"{len(data)} bytes, and there is room for {size}")
    return bytes(data).ljust(size, b"\xff")


def name_bytes(name, size=NAME_SIZE):
    """The alphabet of short messages, or after 0x80 characters of 16 bits."""
    wide = records.needs_unicode(name)
    return padded(b"\x80" + name.encode("utf-16-be") if wide else bytes(records.septets_of(name)), size)


def number_bytes(number, size=11):
    """The length, the kind, and two digits in a byte: up to 20 of them."""
    phone = records.Phone.of(number)
    digits = records.packed_digits(phone.digits)
    return bytes([len(digits) + 1, phone.kind | 0x80]) + padded(digits, size - 1)


def entry(name, number):
    """A record of a phone book."""
    return name_bytes(name) + number_bytes(number) + b"\xff\xff"


def message(number, text, read, hour):
    """A record of the short messages: one that came on 2 January 2026."""
    time = bytes.fromhex("622010") + bytes([hour % 10 << 4 | hour // 10]) + b"\0\0\0"
    packet, = records.split(text)
    phone = records.Phone.of(number)
    packet = packet._replace(kind=records.DELIVER, first=4, validity=b"", times=(time,),
                             address=phone._replace(kind=phone.kind | 0x80))
    return padded(bytes([1 if read else 3]) + number_bytes(CENTRE)[:8] + records.packet_bytes(packet), 176)


SERVICES = (1, 2, 3, 4, 7, 9, 10, 11, 12, 13, 17, 18, 27, 29)
# 1 the PIN can be switched off, 2 contacts, 3 fixed dialling, 4 messages, 7 chosen networks, 9 own numbers,
# 10 and 11 longer numbers for them, 12 the message centre, 13 last calls, 17 the operator's name, 18 service
# numbers, 27 and 29 the toolkit: GSM 11.11 10.3.7


def service_table(services=SERVICES, size=10):
    """Two bits for each service: the card has it, and it is on."""
    return sum(3 << 2 * (n - 1) for n in services).to_bytes(size, "little")


def new_files(who=SUBSCRIBER):
    """What a new card has: path -> File, or None for a directory."""
    imsi = "9" + who.imsi                       # 9: an odd number of digits, and that it is an IMSI
    digits = bytes(int(high + low, 16) for low, high in zip(imsi[::2], imsi[1::2]))
    number = bytes(int(high + low, 16) for low, high in zip(CARD_NUMBER[::2], CARD_NUMBER[1::2]))
    return {
        "3f00": DIRECTORY,
        "3f00/2fe2": File(number, read=ALWAYS, update=NEVER),                               # the card's number
        "3f00/7f20": DIRECTORY,                                                             # GSM
        "3f00/7f20/6f05": binary("01ffffff", read=ALWAYS),                                  # languages: English
        "3f00/7f20/6f07": File(bytes([len(digits)]) + digits, update=ADMIN, rehabilitate=PIN),                # the IMSI
        "3f00/7f20/6f20": binary("ff" * 8 + "07"),                                          # Kc: none
        "3f00/7f20/6f30": File(NETWORK.ljust(24, b"\xff")),                                 # networks that are liked
        "3f00/7f20/6f31": binary("05", update=ADMIN),                                       # looks for its own after 30 minutes
        "3f00/7f20/6f38": File(service_table(), update=ADMIN),
        "3f00/7f20/6f46": File(b"\1" + name_bytes("Made-up SIM", 16), read=ALWAYS, update=ADMIN),   # the operator's name
        "3f00/7f20/6f74": binary("ff" * 16),                                                # channels of the last cells
        "3f00/7f20/6f78": File((1 << int(who.imsi[-1])).to_bytes(2, "big"), update=ADMIN),  # class for access
        "3f00/7f20/6f7b": binary("ff" * 12),                                                # networks that are forbidden
        "3f00/7f20/6f7e": File(b"\xff" * 4 + NETWORK + bytes.fromhex("fffe ff 01"), rehabilitate=PIN),  # where it was: nowhere
        "3f00/7f20/6fad": binary("00000002", read=ALWAYS, update=ADMIN),                    # normal use; the network has 2 digits
        "3f00/7f20/6fae": binary("03", read=ALWAYS, update=ADMIN),                          # phase 2+, which has the toolkit
        "3f00/7f20/6fb7": binary("11f2ff 19f1ff", read=ALWAYS, update=ADMIN),               # emergency: 112, 911
        "3f00/7f10": DIRECTORY,                                                             # telecom
        "3f00/7f10/6f3a": recorded([entry(*c) for c in CONTACTS], 50, invalidate=PIN2, rehabilitate=PIN2),     # contacts
        "3f00/7f10/6f3b": recorded([entry("Made-up fixed", "5550105")], 5, update=PIN2),    # fixed dialling
        "3f00/7f10/6f3c": recorded([message(number, text, n == 0, 9 + n) for n, (number, text) in enumerate(INBOX)]
                                   + [b"\0" + b"\xff" * 175] * 8, 10),                      # messages
        "3f00/7f10/6f40": recorded([entry("Made-up own", OWN_NUMBER)], 2),                  # own numbers
        "3f00/7f10/6f42": recorded([padded(b"", NAME_SIZE) + b"\xfd" + padded(b"", 12)      # how messages are sent:
                                    + padded(number_bytes(CENTRE), 12) + b"\xff" * 3], 1),  # only the centre is given
        "3f00/7f10/6f43": binary("ffff"),                                                   # the last message's number
        "3f00/7f10/6f44": recorded([b"\xff" * (NAME_SIZE + 14)], 10, CYCLIC),               # last calls
        "3f00/7f10/6f49": recorded([entry("Made-up service", "5550106")], 2, update=ADMIN),
        "3f00/7f10/6f4a": recorded([b"\0" + b"\xff" * 12] * 5, 5),                          # longer numbers
        "3f00/7f10/6f4b": recorded([b"\0" + b"\xff" * 12] * 2, 2, update=PIN2),
    }


class Pin:
    """A PIN and its PUK, each with the tries it has left."""
    TRIES, PUK_TRIES = 3, 10

    def __init__(self, code, puk):
        self.code, self.puk = code, puk
        self.tries, self.puk_tries = self.TRIES, self.PUK_TRIES
        self.on = True
        self.given = False          # since the card was reset

    @property
    def open(self):
        return self.given or not self.on

    def check(self, code):
        """The status for a code that was typed."""
        if not self.tries:
            return BLOCKED
        if code != self.code:
            self.tries -= 1
            self.given = False
            return WRONG if self.tries else BLOCKED
        self.tries, self.given = self.TRIES, True
        return DONE

    def unblock(self, puk, code):
        if not self.puk_tries:
            return BLOCKED
        if puk != self.puk:
            self.puk_tries -= 1
            return WRONG if self.puk_tries else BLOCKED
        self.code, self.tries, self.puk_tries = code, self.TRIES, self.PUK_TRIES
        self.on = self.given = True
        return DONE

    def status(self):
        """Two bytes: that it was set, and the tries left, for it and its PUK."""
        return bytes([0x80 | self.tries, 0x80 | self.puk_tries])


def typed(digits):
    """A PIN as the phone sends it."""
    return padded(digits.encode(), 8)


# answers: GSM 11.11 9.4
DONE = b"\x90\0"
NO_FILE_CHOSEN, OUT_OF_RANGE, NOT_FOUND, WRONG_KIND = b"\x94\0", b"\x94\2", b"\x94\4", b"\x94\x08"
WRONG, NOT_NOW, INVALID, BLOCKED = b"\x98\4", b"\x98\x08", b"\x98\x10", b"\x98\x40"
WRONG_PLACE, UNKNOWN, WRONG_CLASS = b"\x6b\0", b"\x6d\0", b"\x6e\0"


# the toolkit: GSM 11.14

def element(tag, *parts):
    data = b"".join(parts)
    return bytes([tag] + [0x81] * (len(data) > 127) + [len(data)]) + data


def elements(data):
    """[(tag, value)] without the bit that says that an element must be understood."""
    reader, found = records.Reader(data), []
    while reader.at < len(data):
        tag, size = reader.take(2)
        found.append((tag & 0x7f, reader.take(reader.byte() if size == 0x81 else size)))
    return found


COMMAND, DEVICES, RESULT, NAME, TEXT, ITEM, CHOSEN, LENGTHS = 1, 2, 3, 5, 0x0d, 0x0f, 0x10, 0x11
MUST = 0x80
CARD, PHONE, SCREEN, KEYS = 0x81, 0x82, 2, 1
SET_UP_MENU, SHOW_TEXT, GET_INPUT, CHOOSE = 0x25, 0x21, 0x23, 0x24
WAIT_FOR_KEY, ANY_TEXT = 0x81, 1        # of SHOW_TEXT, that the user clears it; of GET_INPUT, not only digits
EIGHT_BITS = b"\4"
MENU = {1: "About", 2: "Say hello", 3: "Pick a colour"}
COLOURS = {1: "Red", 2: "Green", 3: "Blue"}


def gsm(text):
    return bytes(records.septets_of(text))


def list_of(items):
    return b"".join(element(ITEM | MUST, bytes([n]), gsm(text)) for n, text in items.items())


class Toolkit:
    """A small menu of the card's. The phone says what it can do, the card has
    a command ready, tells so in the status 91, and the phone fetches it and
    answers it."""

    def __init__(self):
        self.ready = b""            # the command that waits to be fetched
        self.number = 0
        self.going = None           # what goes on since the user chose from the menu

    def command(self, kind, qualifier, target, *parts):
        self.number = self.number % 0xfe + 1
        self.ready = element(0xd0, element(COMMAND | MUST, bytes([self.number, kind, qualifier])),
                             element(DEVICES | MUST, bytes([CARD, target])), *parts)

    def menu(self):
        self.command(SET_UP_MENU, 0, PHONE, element(NAME | MUST, gsm("Made-up SIM")), list_of(MENU))

    def show(self, text):
        self.command(SHOW_TEXT, WAIT_FOR_KEY, SCREEN, element(TEXT | MUST, EIGHT_BITS, gsm(text)))

    def choice(self, item):
        """What the card does for an item of its menu: each yield waits for the
        phone's answer."""
        if item == 1:
            self.show("A made-up card for the emulator.")
        elif item == 2:
            self.command(GET_INPUT, ANY_TEXT, PHONE, element(TEXT | MUST, EIGHT_BITS, gsm("Your name?")),
                         element(LENGTHS | MUST, bytes([1, 20])))
            answer = yield
            self.show("Hello, " + records.text_of(answer.get(TEXT, EIGHT_BITS)[1:]) + "!")
        elif item == 3:
            self.command(CHOOSE, 0, PHONE, element(NAME | MUST, gsm("Colours")), list_of(COLOURS))
            answer = yield
            self.show("You picked " + COLOURS.get(answer.get(CHOSEN, b"\0")[0], "nothing") + ".")
        yield

    def chosen(self, data):
        """An envelope: the user chose from the card's menu."""
        (tag, inner), = elements(data)
        if tag != 0xd3 & 0x7f:
            return False
        self.going = self.choice(dict(elements(inner))[CHOSEN][0])
        next(self.going)
        return True

    def answered(self, data):
        """The phone's answer to a command; one that wasn't done ends it all."""
        answer = dict(elements(data))
        if self.going:
            try:
                if answer[RESULT][0] < 0x10:
                    self.going.send(answer)
                    return
            except StopIteration:
                pass
            self.going = None


# the card

class Exchange(NamedTuple):
    """A command and its answer."""
    header: bytes
    data: bytes         # what came with it
    place: str          # the file or directory that is chosen after it
    given: bytes        # the data of the answer
    status: bytes

    @property
    def name(self):
        if self.header[0] != GSM_CLASS:
            return f"class {self.header[0]:02x}, {self.header[1]:02x}"
        return INSTRUCTIONS.get(self.header[1], f"{self.header[1]:02x}")

    @property
    def file(self):
        """What it is about: for a SELECT that failed, what isn't there."""
        if self.header[1] == SELECT and self.status == NOT_FOUND:
            directory = self.place if self.place[-4:-2] in ("3f", "7f") else self.place[:-5]
            return f"{directory}/{self.data.hex()}"
        return self.place

    def __str__(self):
        parts = self.header.hex(" "), self.name, self.data.hex(), f"[{self.file}]", self.given.hex(), self.status.hex()
        return " ".join(filter(None, parts))


ADN, IMSI, LOCI = "3f00/7f10/6f3a", "3f00/7f20/6f07", "3f00/7f20/6f7e"
# With fixed dialling on, which an invalid ADN means, these become invalid when
# they are first selected: a phone that knows of it makes them valid again, and
# another can't use the card (10.3.7)
HIDDEN = IMSI, LOCI
# of a directory's status; the phone starts at 1.8 V, and starts the card once
# more, at 3 V, if this doesn't say that it takes them
CLOCK_MAY_STOP, ANY_VOLTAGE = 0x01, 0x30


class Card(T0):
    TAKES_DATA = frozenset({SELECT, UPDATE_BINARY, UPDATE_RECORD, SEEK, VERIFY, CHANGE, DISABLE, ENABLE,
                            UNBLOCK, RUN_ALGORITHM, TERMINAL_PROFILE, ENVELOPE, TERMINAL_RESPONSE})
    CHANGES = frozenset({UPDATE_BINARY, UPDATE_RECORD, VERIFY, CHANGE, DISABLE, ENABLE, UNBLOCK, INVALIDATE, REHABILITATE})

    def __init__(self, path=None, subscriber=SUBSCRIBER, **options):
        """path: a file that keeps what is on the card between runs."""
        super().__init__(**options)
        self.path, self.subscriber = path, subscriber
        self.log = lambda what: None        # gets each Exchange, and "reset"
        self.files = new_files(subscriber)
        self.pins = {PIN: Pin(typed("1234"), typed("12345678")), PIN2: Pin(typed("5678"), typed("87654321"))}
        self.directory, self.chosen, self.record = "3f00", None, 0
        self.toolkit = Toolkit()
        self.hidden = False             # HIDDEN were made invalid since the reset
        if path and path.exists():
            try:
                self.load(json.loads(path.read_text()))
            except (ValueError, KeyError, TypeError) as e:
                raise SystemExit(f"{path} is no card that --sim-card kept: {e!r}") from None

    def reset(self):
        self.directory, self.chosen, self.record = "3f00", None, 0
        for pin in self.pins.values():
            pin.given = False
        self.hidden = False
        for path in HIDDEN:
            self.files[path].valid = True
        self.toolkit = Toolkit()
        self.log("reset")
        return super().reset()

    # kept between runs

    def kept(self):
        return dict(
            pins={str(n): dict(code=pin.code.hex(), puk=pin.puk.hex(), tries=pin.tries, puk_tries=pin.puk_tries, on=pin.on)
                  for n, pin in self.pins.items()},
            files={name: dict(data=bytes(file.data).hex(), valid=file.valid) for name, file in self.files.items() if file})

    def load(self, kept):
        for n, pin in self.pins.items():
            was = kept["pins"][str(n)]
            pin.code, pin.puk = bytes.fromhex(was["code"]), bytes.fromhex(was["puk"])
            pin.tries, pin.puk_tries, pin.on = was["tries"], was["puk_tries"], was["on"]
        for name, was in kept["files"].items():
            file, data = self.files.get(name), bytes.fromhex(was["data"])
            if file and len(file.data) == len(data):
                file.data[:], file.valid = data, was["valid"]

    def save(self):
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            new = self.path.with_name(self.path.name + ".tmp")
            new.write_text(json.dumps(self.kept(), indent=1) + "\n")
            new.replace(self.path)

    # commands

    def takes(self, header):
        return super().takes(header) if header[0] == GSM_CLASS else 0

    def answer(self, header, data):
        kind, instruction, p1, p2, length = header
        if kind != GSM_CLASS:
            result = WRONG_CLASS        # a USIM's commands, say
        elif instruction == GET_RESPONSE:
            result = self.give(self.response, length)
        elif instruction not in self.DOES:
            result = UNKNOWN
        else:
            self.response = b""
            result = self.DOES[instruction](self, p1, p2, length, data)
            if self.response and result == DONE:
                result = bytes([0x9f, len(self.response)])
            if instruction in self.CHANGES:
                self.save()
        if result[-2:] == DONE and self.toolkit.ready:
            result = result[:-2] + bytes([0x91, len(self.toolkit.ready)])
        self.log(Exchange(header, data, self.chosen or self.directory, result[:-2], result[-2:]))
        return result if len(result) == 2 else bytes([instruction]) + result

    def give(self, data, length):
        """An answer with data, of which the phone takes length bytes, 0 for 256."""
        length = length or 256
        if length > len(data):
            return bytes([0x67, len(data) & 0xff])
        return data[:length] + DONE

    def select(self, p1, p2, length, data):
        if length != 2:
            return b"\x67\2"
        name, here = data.hex(), self.directory
        above = here.rpartition("/")[0]
        # a file in this directory, or a directory: in this one, beside it, above it, itself, the first
        path = next((path for path in (f"{here}/{name}", f"{above}/{name}", above, here, "3f00")
                     if path[-4:] == name and path in self.files and (path == f"{here}/{name}" or not self.files[path])), None)
        if not path:
            return NOT_FOUND
        file = self.files[path]
        self.record, self.chosen = 0, path if file else None
        if file:
            if path in HIDDEN and not self.hidden and not self.files[ADN].valid:
                self.hidden = True
                for hidden in HIDDEN:
                    self.files[hidden].valid = False
            self.response = file.status(data)
        else:
            self.directory = path
            self.response = self.directory_status()
        return DONE

    def directory_status(self):
        inside = [path for path in self.files if path.rpartition("/")[0] == self.directory]
        directories = sum(self.files[path] is None for path in inside)
        pin, pin2 = self.pins[PIN], self.pins[PIN2]
        tail = bytes([CLOCK_MAY_STOP | ANY_VOLTAGE | 0x80 * (not pin.on), directories, len(inside) - directories, 4, 0, *pin.status(), *pin2.status()])
        return bytes([0, 0, 0x10, 0, *bytes.fromhex(self.directory[-4:]), 1 if self.directory == "3f00" else 2,
                      0, 0, 0, 0, 0, len(tail)]) + tail

    def status(self, p1, p2, length, data):
        return self.give(self.directory_status(), length)

    def may(self, what):
        """The file that is chosen, or why it can't be used that way."""
        if not self.chosen:
            return None, NO_FILE_CHOSEN
        file = self.files[self.chosen]
        if not file.valid and what in ("read", "update"):
            return None, INVALID
        need = file.access[what]
        return (file, None) if not need or need in self.pins and self.pins[need].open else (None, WRONG)

    def on_binary(self, what, offset, length, data=None):
        file, problem = self.may(what)
        if not file:
            return problem
        if file.structure != TRANSPARENT:
            return WRONG_KIND
        if offset >= len(file.data):
            return WRONG_PLACE
        if data is None:
            return self.give(bytes(file.data[offset:]), length)
        if offset + len(data) > len(file.data):
            return bytes([0x67, 0])
        file.data[offset:offset + len(data)] = data
        return DONE

    def read_binary(self, p1, p2, length, data):
        return self.on_binary("read", p1 << 8 | p2, length)

    def update_binary(self, p1, p2, length, data):
        return self.on_binary("update", p1 << 8 | p2, length, data)

    def on_record(self, what, number, mode, length, data=None):
        file, problem = self.may(what)
        if not file:
            return problem
        if file.structure == TRANSPARENT:
            return WRONG_KIND
        if mode not in (2, 3, 4) or data is not None and file.structure == CYCLIC and mode != 3:
            return WRONG_PLACE
        if (length or 256) != file.record:
            return bytes([0x67, file.record])
        now = self.record
        if mode == 4:
            now = number or now
        elif data is not None and file.structure == CYCLIC:
            now = 1                     # the oldest makes place for it, and it is the first now
            file.data[:] = file.data[-file.record:] + file.data[:-file.record]
        elif file.structure == CYCLIC:
            now = (now % file.count + 1 if mode == 2 else (now - 2) % file.count + 1) if now else 1 if mode == 2 else file.count
        else:
            now = now + 1 if mode == 2 else (now or file.count + 1) - 1
        if not 1 <= now <= file.count:
            return OUT_OF_RANGE
        if mode != 4:
            self.record = now
        if data is None:
            return self.give(bytes(file.data[file.place(now)]), length)
        file.data[file.place(now)] = data
        return DONE

    def read_record(self, p1, p2, length, data):
        return self.on_record("read", p1, p2, length)

    def update_record(self, p1, p2, length, data):
        return self.on_record("update", p1, p2, length, data)

    def seek(self, p1, p2, length, data):
        file, problem = self.may("read")
        if not file:
            return problem
        if file.structure != LINEAR:
            return WRONG_KIND
        kind, mode = p2 >> 4, p2 & 15
        if kind > 1 or mode > 3:
            return WRONG_PLACE
        numbers = {0: range(1, file.count + 1), 1: range(file.count, 0, -1), 2: range(self.record + 1, file.count + 1),
                   3: range((self.record or file.count + 1) - 1, 0, -1)}[mode]
        found = next((n for n in numbers if file.data[file.place(n)].startswith(data)), None)
        if not found:
            return NOT_FOUND
        self.record = found
        self.response = bytes([found]) * kind
        return DONE

    # PINs: P2 is 1 or 2, but 0 for the first where the PUK comes

    def verify(self, p1, p2, length, data):
        pin = self.pins.get(p2)
        if not pin or length != 8:
            return WRONG_PLACE if not pin else b"\x67\x08"
        return pin.check(data) if pin.on else NOT_NOW

    def change(self, p1, p2, length, data):
        pin = self.pins.get(p2)
        if not pin or length != 16:
            return WRONG_PLACE if not pin else b"\x67\x10"
        result = pin.check(data[:8]) if pin.on else NOT_NOW
        if result == DONE:
            pin.code = data[8:]
        return result

    def switch(self, on, p2, length, data):
        if p2 != PIN or length != 8:
            return WRONG_PLACE if p2 != PIN else b"\x67\x08"
        pin = self.pins[PIN]
        result = pin.check(data) if pin.on != on else NOT_NOW
        if result == DONE:
            pin.on = on
        return result

    def disable(self, p1, p2, length, data):
        return self.switch(False, p2, length, data)

    def enable(self, p1, p2, length, data):
        return self.switch(True, p2, length, data)

    def unblock(self, p1, p2, length, data):
        pin = self.pins.get(p2 or PIN) if p2 != PIN else None
        if not pin or length != 16:
            return WRONG_PLACE if not pin else b"\x67\x10"
        return pin.unblock(data[:8], data[8:])

    # the rest

    def validity(self, what, valid):
        file, problem = self.may(what)
        if not file:
            return problem
        if file.valid == valid:
            return INVALID
        file.valid = valid
        return DONE

    def invalidate(self, p1, p2, length, data):
        return self.validity("invalidate", False)

    def rehabilitate(self, p1, p2, length, data):
        return self.validity("rehabilitate", True)

    def run_algorithm(self, p1, p2, length, data):
        if length != 16:
            return b"\x67\x10"
        if self.directory != "3f00/7f20" or not self.pins[PIN].open:
            return WRONG
        self.response = b"".join(self.subscriber.authenticate(data))
        return DONE

    def sleep(self, p1, p2, length, data):
        return DONE

    def profile(self, p1, p2, length, data):
        self.toolkit.menu()
        return DONE

    def envelope(self, p1, p2, length, data):
        return DONE if self.toolkit.chosen(data) else UNKNOWN

    def fetch(self, p1, p2, length, data):
        ready = self.toolkit.ready
        if not ready or length != len(ready):
            return bytes([0x67, len(ready)])
        self.toolkit.ready = b""
        return ready + DONE

    def terminal_response(self, p1, p2, length, data):
        self.toolkit.answered(data)
        return DONE

    DOES = {SELECT: select, STATUS: status, READ_BINARY: read_binary, UPDATE_BINARY: update_binary,
            READ_RECORD: read_record, UPDATE_RECORD: update_record, SEEK: seek, VERIFY: verify,
            CHANGE: change, DISABLE: disable, ENABLE: enable, UNBLOCK: unblock, INVALIDATE: invalidate,
            REHABILITATE: rehabilitate, RUN_ALGORITHM: run_algorithm, SLEEP: sleep, TERMINAL_PROFILE: profile,
            ENVELOPE: envelope, FETCH: fetch, TERMINAL_RESPONSE: terminal_response}
