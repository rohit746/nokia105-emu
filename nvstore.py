"""The phone's storage in the flash: the parameter sector, the fixed NV with the
product information behind it, and the running NV. docs/FLASH.md, "Saved
state", has the format and the firmware addresses behind it, and
docs/nv-items.csv who owns which item.

    storage = Storage(flash)                # the 4 MB, as SavedPhone.load() gives them
    storage.running.items()                 # {item: its bytes}, what the phone reads
    storage.running.write(0x2c4, data)      # as the firmware does: a new record, the old one deleted
    flash = storage.to_flash()              # the 4 MB again

Storage(flash).to_flash() is flash, byte for byte. Checksums aren't kept but
made again, so that says they are understood; one that is wrong is kept as it
was found. RunningNV.make(items) is a new running NV with nothing else in it,
no deleted records either, and row(item) the catalogue's row of an item.

The storage of a real phone holds its owner's messages, contacts, serial number
and IMEI, and deleted records keep what they held until their sector is erased:
never print contents, and test with made-up ones.
"""
import csv
import functools
import struct
from pathlib import Path
from typing import NamedTuple

FLASH_SIZE = 0x400000
SECTOR = 0x8000
PARAMETERS, FIXED, RUNNING = 0x388000, 0x390000, 0x398000   # the layout at flash 0x000107c4
PRODUCT = 0x7c00            # in the fixed NV's sector
CATALOGUE = Path(__file__).resolve().parent / "docs" / "nv-items.csv"

LAST_ITEM = 0x1599          # a record of a higher number doesn't count (kern 0x04032f32)
UNCHECKED = range(0x4000, 0x8000)   # numbers whose records have no checksum (kern 0x04033ce6)
HEADER = 8                  # of a record: number, checksum, number, size
TAIL = 6                    # of a sector: mark of a cleaning, erases, 0x55aa
IN_USE, BLANK = 0x55aa, 0xffff
SUM_START, SUM_NONE = 0xc50f, 0x5aa5        # kern_data 0x040c3422, kern 0x04032e06

DONE, WRITTEN, SPARE, NEW = 0x1812, 0x7e7f, 0x3a3e, 0x5c56      # marks of the fixed NV's sector


def crc16(data, crc=0):
    """The checksum of the fixed NV (kern 0x0403c158): CRC-16 with 0xa001."""
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = crc >> 1 ^ (0xa001 if crc & 1 else 0)
    return crc


def halfwords(data):
    return struct.unpack(f"<{len(data) // 2}H", data)


def used(data):
    """How many bytes there are up to the last that isn't erased."""
    return len(data.rstrip(b"\xff"))


class Bad(ValueError):
    """Storage that the firmware wouldn't take, or that has no room."""


# the running NV

class Record:
    """An item as it lies in a sector. number is the first of the two numbers:
    the item's, 0 once it is deleted, or 0xffff if the record was cut off.
    checksum and padding are None when they are what the firmware writes, so
    that they follow from the rest."""

    def __init__(self, item, data, number=None, checksum=None, padding=None):
        self.item, self.data, self.checksum, self.padding = item, bytes(data), checksum, padding
        self.number = item if number is None else number

    @property
    def size(self):
        """In the flash: the header, and the data up to a halfword."""
        return HEADER + len(self.data) + (len(self.data) & 1)

    def sum(self, address):
        """The checksum of a record at address, of which only the low 16 bits
        count: it is over the second number, the size and the data."""
        if self.item in UNCHECKED:
            return SUM_NONE
        return SUM_START + address + 4 + sum(halfwords(self.body()[4:])) & 0xffff

    def body(self):
        padding = b"" if not len(self.data) & 1 else b"\xff" if self.padding is None else self.padding
        return struct.pack("<4H", self.number, 0, self.item, len(self.data)) + self.data + padding

    def to_bytes(self, address):
        checksum = self.sum(address) if self.checksum is None else self.checksum
        return self.body()[:2] + struct.pack("<H", checksum) + self.body()[4:]

    @property
    def counts(self):
        """Whether the firmware takes the record for the item."""
        return self.number == self.item and self.checksum is None and 0 < self.item <= LAST_ITEM

    @classmethod
    def parse(cls, data, at, end, address):
        """The record at data[at:end], or None if it doesn't fit there."""
        if at + HEADER > end:
            return None
        number, checksum, item, size = struct.unpack_from("<4H", data, at)
        if at + HEADER + size + (size & 1) > end:
            return None
        body = data[at + HEADER:at + HEADER + size]
        padding = data[at + HEADER + size:][:size & 1]
        record = cls(item, body, number, None, None if padding in (b"", b"\xff") else padding)
        record.checksum = None if checksum == record.sum(address) else checksum
        return record


class Sector:
    """32 KB of the running NV: records one behind the other, erased bytes, and
    three halfwords: the mark of a cleaning, how often the sector was erased
    and 0x55aa. rest: what follows the records and is neither one nor erased. rank: the count of erases as the firmware compares
    it (from a restart on it has one more than the flash)."""

    def __init__(self, address, records=(), rest=b"", mark=BLANK, erases=0, state=IN_USE):
        self.address, self.records, self.rest = address, list(records), rest
        self.mark, self.erases, self.state = mark, erases, state
        self.rank = erases + 1 & 0xffff

    @classmethod
    def parse(cls, data, address):
        body, records, at = data[:SECTOR - TAIL], [], 0
        end = used(body)
        while at < end:
            record = Record.parse(body, at, len(body), address + at)
            if record is None:
                break
            records.append(record)
            at += record.size
        return cls(address, records, body[at:max(at, end)], *struct.unpack("<3H", data[-TAIL:]))

    def to_bytes(self):
        out, at = [], self.address
        for record in self.records:
            out.append(record.to_bytes(at))
            at += record.size
        body = b"".join(out) + self.rest
        if len(body) > SECTOR - TAIL:
            raise Bad(f"the sector at {self.address:#x} is too full")
        return body.ljust(SECTOR - TAIL, b"\xff") + struct.pack("<3H", self.mark, self.erases, self.state)

    @property
    def room(self):
        return SECTOR - TAIL - sum(r.size for r in self.records) - len(self.rest)

    @property
    def waste(self):
        """The bytes that cleaning would free."""
        return sum(r.size for r in self.records if not r.counts) + len(self.rest)

    def erase(self):
        self.records, self.rest, self.mark, self.state = [], b"", BLANK, IN_USE
        self.erases = self.rank = self.erases + 1 & 0xffff


class RunningNV:
    """The items the phone reads and writes while it is on. One sector, the
    first, is spare: only a cleaning uses it. The others can have records of
    any item. The methods change the sectors as the firmware does, to the
    byte: tools/nv_items.py replays the writes of runs on them."""

    def __init__(self, data, address=RUNNING):
        if len(data) % SECTOR or len(data) < 2 * SECTOR:
            raise Bad("the running NV is made of sectors of 32 KB, two or more")
        self.sectors = [Sector.parse(data[at:at + SECTOR], address + at) for at in range(0, len(data), SECTOR)]
        # item -> its record: of two the later one (kern 0x04033350)
        self.places = {r.item: r for s in self.sectors[1:] if s.state == IN_USE for r in s.records if r.counts}

    @classmethod
    def make(cls, items=(), sectors=(FLASH_SIZE - RUNNING) // SECTOR, address=RUNNING):
        """A running NV with these items, {item: bytes}, and nothing else.
        The firmware adds those of the fixed NV that are missing."""
        blank = b"\xff" * (SECTOR - TAIL) + struct.pack("<3H", BLANK, 0, IN_USE)
        made = cls(blank * sectors, address)
        for item, data in sorted(dict(items).items()):
            made.write(item, data)
        return made

    def to_bytes(self):
        return b"".join(sector.to_bytes() for sector in self.sectors)

    @property
    def spare(self):
        return self.sectors[0]

    def items(self):
        return {item: self.places[item].data for item in sorted(self.places)}

    def read(self, item):
        return self.places[item].data

    def delete(self, item):
        """Delete an item. One that the fixed NV has comes back at the next start."""
        record = self.places.pop(item, None)
        if record:
            record.number = 0

    def write(self, item, data, sector=None):
        """Write an item (kern 0x040339a2): a new record, in the sector given
        or the one chosen(), and only then is the old one deleted. When no
        sector has room, the worst are cleaned. The sector it went to."""
        if not 0 < item <= LAST_ITEM or not data:
            raise Bad(f"no item {item:#x} of {len(data)} bytes can be written")
        record = Record(item, data)
        for _ in self.sectors:
            sector = sector or self.chosen(record.size)
            if sector or not self.clean():
                break
        if sector is None or sector.room < record.size:
            raise Bad(f"no room for item {item:#x}")
        self.put(record, sector)
        return sector

    def put(self, record, sector):
        sector.records.append(record)
        old = self.places.get(record.item)
        self.places[record.item] = record
        if old:
            old.number = 0

    def chosen(self, size):
        """The sector for a record of that size, or None: the one erased least
        often, then with the least waste, then the fullest (kern 0x04032c74)."""
        fits = [s for s in self.sectors[1:] if s.state == IN_USE and not s.rest and s.room >= size]
        return min(fits, key=lambda s: (s.rank, s.waste, s.room), default=None)

    def worst(self):
        """The sector with the most waste."""
        return max(self.sectors[1:], key=lambda s: s.waste)

    def due(self):
        """Whether T_EFS would begin a cleaning now (kern 0x04033aae)."""
        waste, room = self.worst().waste, max(s.room for s in self.sectors[1:])
        return waste > 0 and (waste > SECTOR * 3 // 4 or room < 0x2000)

    def clean(self, sector=None):
        """Free what is deleted in a sector, or in the worst: what counts moves
        to the spare sector and back (kern 0x04033174). False if there is
        nothing to free."""
        sector = sector or self.worst()
        if not sector.waste:
            return False
        for _ in self.cleaning(sector):
            pass
        return True

    def cleaning(self, sector):
        """The same as an iterator that stops after every change of the flash
        (T_EFS does it in such steps between its requests, kern 0x04033bbc).
        Wherever the power goes off, start() makes the sector whole."""
        n, spare = self.sectors.index(sector), self.spare
        spare.erase()
        spare.mark = n << 8 | 0xff              # the copy isn't complete
        yield "begun"
        yield from self.move(sector, spare)
        spare.mark = n << 8 | ~n & 0xff         # it is, and the sector may be erased
        yield "copied"
        yield from self.move_back(sector)

    def move_back(self, sector):
        sector.erase()
        yield "erased"
        yield from self.move(self.spare, sector)
        self.spare.mark = 0                     # done; the copy stays until the spare sector is needed
        yield "done"

    def move(self, source, target):
        for record in source.records:
            if record.counts:
                copy = Record(record.item, record.data)
                target.records.append(copy)
                self.places[record.item] = copy
                yield "moved"

    def start(self):
        """What the phone does at a start (kern 0x0403374e): finish a cleaning
        that was cut off, if the copy was complete (0x040336b6), and delete
        what doesn't count: records that are cut off or wrong, and all but the
        last of an item."""
        for sector in self.sectors:
            if sector.state != IN_USE:          # its erasing was cut off, and its count is lost
                sector.erase()
                sector.erases = BLANK
        n, low = divmod(self.spare.mark, 0x100)
        if n + low == 0xff and 0 < n < len(self.sectors):
            for _ in self.move_back(self.sectors[n]):
                pass
        if used(self.spare.to_bytes()[:-TAIL]):
            self.spare.erase()
        self.places = {}
        for sector in self.sectors[1:]:
            sector.rank = sector.erases + 1 & 0xffff
            for record in list(sector.records):
                if record.counts:
                    old = self.places.get(record.item)
                    self.places[record.item] = record
                    if old:
                        old.number = 0
                else:
                    record.number = 0
            if sector.records and not any(r.counts for r in sector.records):
                sector.erase()


# the fixed NV and the product information

class Fixed(NamedTuple):
    item: int
    data: bytes
    padding: bytes = None       # None: zeros up to the next word


class FixedNV:
    """The sector the factory writes: items one behind the other, and from
    0x7c00 on the product information. The last halfwords are the size of the
    first part, the checksum of the second, where that one is, and a mark that
    says how far the last change got (kern 0x0405f1a6)."""

    def __init__(self, data):
        if len(data) != SECTOR:
            raise Bad("the fixed NV is a sector of 32 KB")
        checksum, self.number = struct.unpack_from("<2H", data)
        size, product_checksum, self.product_at, self.mark = struct.unpack("<4H", data[-8:])
        self.list, at = [], 4
        while at + 4 <= PRODUCT:
            item, length = struct.unpack_from("<2H", data, at)
            end = at + 4 + length + 3 & ~3
            if item == BLANK or not item or not length or end > PRODUCT:
                break
            padding = data[at + 4 + length:end]
            self.list.append(Fixed(item, data[at + 4:at + 4 + length], None if padding == bytes(len(padding)) else padding))
            at = end
        self.rest = data[at:at + used(data[at:PRODUCT])]    # nothing, if the chain ends as it should
        self.product = ProductInfo(data[PRODUCT:-8])
        self.size = None if size == at else size            # as with a record's checksum: None is right
        self.checksum = None if checksum == crc16(data[2:at]) else checksum
        self.product_checksum = None if product_checksum == crc16(self.product.to_bytes()) else product_checksum

    @classmethod
    def make(cls, items, number=1, product=b""):
        """A fixed NV with these items, {item: bytes}."""
        made = cls(b"\xff" * SECTOR)
        made.number, made.product_at, made.mark = number, PRODUCT, DONE
        made.list = [Fixed(item, bytes(data)) for item, data in dict(items).items()]
        made.product = ProductInfo(product.ljust(PRODUCT_SIZE, b"\xff"))
        made.size = made.checksum = made.product_checksum = None
        return made

    def first_part(self):
        """The number and the items, without the checksum in front."""
        out = [struct.pack("<H", self.number)]
        for item, data, padding in self.list:
            out += [struct.pack("<2H", item, len(data)), data, bytes(-len(data) % 4) if padding is None else padding]
        return b"".join(out)

    def to_bytes(self):
        first, product = self.first_part(), self.product.to_bytes()
        start = struct.pack("<H", crc16(first) if self.checksum is None else self.checksum) + first
        if len(start) + len(self.rest) > PRODUCT:
            raise Bad("the fixed NV is too full")
        return (start + self.rest).ljust(PRODUCT, b"\xff") + product + struct.pack(
            "<4H", len(start) if self.size is None else self.size,
            crc16(product) if self.product_checksum is None else self.product_checksum, self.product_at, self.mark)

    def items(self):
        return {f.item: f.data for f in reversed(self.list)}    # the first of two is the one found (kern 0x0400d808)

    def read(self, item):
        return self.items()[item]

    def write(self, item, data):
        """Change an item, in its place and at its size, as the firmware does
        (kern 0x04032694). The phone notices at its next start that the
        checksum is another, and copies every item from here to the running
        NV again (kern 0x0400ddae): what the phone had changed is gone."""
        at = next((i for i, f in enumerate(self.list) if f.item == item), None)
        if at is None or len(self.list[at].data) != len(data):
            raise Bad(f"the fixed NV has no item {item:#x} of {len(data)} bytes")
        self.list[at] = self.list[at]._replace(data=bytes(data))


class Fields:
    """Bytes with named fields, FIELDS: name -> (offset, size)."""
    FIELDS, SIZE = {}, 0

    def __init__(self, data):
        if len(data) != self.SIZE:
            raise Bad(f"{type(self).__name__} is {self.SIZE:#x} bytes")
        self.data = bytearray(data)

    def __getitem__(self, name):
        at, size = self.FIELDS[name]
        return bytes(self.data[at:at + size])

    def __setitem__(self, name, value):
        at, size = self.FIELDS[name]
        if len(value) != size:
            raise Bad(f"{name} is {size:#x} bytes")
        self.data[at:at + size] = value

    def to_bytes(self):
        return bytes(self.data)


STATIONS = 11
PRODUCT_SIZE = SECTOR - PRODUCT - 8


class ProductInfo(Fields):
    """What the factory's stations noted (kern 0x04037830, user 0x08042e48):
    two serial numbers and, for each station, its name and how the phone did.
    The rest of the 1 KB is erased."""
    SIZE = PRODUCT_SIZE
    FIELDS = {"magic": (0, 4), "serial_1": (4, 0x18), "serial_2": (0x1c, 0x18), "stations": (0x34, 4),
              "station_names": (0x38, 10 * STATIONS), "one_is_failed": (0xdb, 1),
              "not_done": (0xfc, 2), "result": (0xfe, 2)}
    MAGIC = b"90PS"

    def stations(self):
        """[(name, "passed", "failed" or "not done")]. A bit of result says how it went, in one
        of two ways: 1 for passed and 0 for not done, or 0 for passed and 1 for the other two."""
        count, result, not_done = (int.from_bytes(self[name], "little") for name in ("stations", "result", "not_done"))
        names, one_is_failed = self["station_names"], self["one_is_failed"] != b"\0"

        def went(i):
            if bool(result >> i & 1) != one_is_failed:
                return "passed"
            return "failed" if one_is_failed and not not_done >> i & 1 else "not done"
        return [(names[10 * i:10 * i + 10].split(b"\0")[0], went(i)) for i in range(count if count <= STATIONS else 0)]


class Parameters(Fields):
    """The parameter sector: a record of 0x1a18 bytes of the SIM lock, which AT
    commands of the factory write (user 0x080f9706). settings_size says how
    many bytes of settings count."""
    SIZE = SECTOR
    RECORD = 0x1a18
    FIELDS = {"key": (0x008, 0x208), "signature": (0x210, 0x100), "checked": (0x310, 0x140), "checked_2": (0x450, 0x20),
              "written_only": (0x470, 0x20), "settings_size": (0x490, 4), "settings": (0x494, 0x14ec),
              "identity": (0x1980, 0x96)}


class Storage:
    """The storage in the flash; everything else of the flash stays as it is."""

    def __init__(self, flash):
        if len(flash) != FLASH_SIZE:
            raise Bad("the flash is 4 MB")
        self.flash = bytes(flash)
        self.parameters = Parameters(flash[PARAMETERS:PARAMETERS + SECTOR])
        self.fixed = FixedNV(flash[FIXED:FIXED + SECTOR])
        self.running = RunningNV(flash[RUNNING:])

    @property
    def product(self):
        return self.fixed.product

    def areas(self):
        """name -> (address, bytes) of what to_flash() writes."""
        return {"parameter sector": (PARAMETERS, self.parameters.to_bytes()), "fixed NV": (FIXED, self.fixed.to_bytes()),
                "running NV": (RUNNING, self.running.to_bytes())}

    def to_flash(self):
        flash = bytearray(self.flash)
        for address, data in self.areas().values():
            flash[address:address + len(data)] = data
        return bytes(flash)


# the catalogue

class Row(NamedTuple):
    """A line of docs/nv-items.csv; docs/FLASH.md says what the columns mean."""
    first: int
    last: int
    size: str
    fixed: str
    name: str
    owner: str
    holds: str
    seen: str
    readers: str
    writers: str
    evidence: str


OWNERLESS = "unknown"
# what a row can hold: what the owner wrote, received or did; what tells this phone or its SIM from
# others; what the owner chose; what the factory set; what the phone notes for itself
HOLDS = "user", "identity", "setting", "factory", "state", "unknown"


@functools.cache
def catalogue(path=CATALOGUE):
    with open(path, newline="", encoding="utf-8") as file:
        head, *lines = csv.reader(file)
    if tuple(head) != Row._fields:
        raise SystemExit(f"{path.name}: the first line should be {','.join(Row._fields)}")
    return [Row(int(first, 16), int(last, 16), *rest) for first, last, *rest in lines]


def row(item):
    """The catalogue's row that an item is in."""
    return next(r for r in catalogue() if r.first <= item <= r.last)


def user_items():
    """The items that hold what the owner wrote, received or did."""
    return [item for r in catalogue() if r.holds == "user" for item in range(r.first, r.last + 1)]
