#!/usr/bin/env python3
"""Tests of the phone's storage (nvstore.py) and of the catalogue of its items
(docs/nv-items.csv, tools/nv_items.py). Every item here is made up: the storage
of a real phone holds its owner's data. tools/nv_items.py check compares both
with the firmware and your dump.

usage: .venv/bin/python -I tests/test_nvstore.py   (make unit)
"""
import random
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import citations  # noqa: E402
import ledger  # noqa: E402
import nv_items  # noqa: E402
import nvstore  # noqa: E402
import options  # noqa: E402
from segments import Segment  # noqa: E402

SECTOR = nvstore.SECTOR
PLACE = nvstore.RUNNING + SECTOR      # of a record whose address has 0 in its low 16 bits
ITEMS = {9: b"made up!", 0x2c4: b"odd", 0x547: bytes(range(56)), 0xdb1: b"\1"}


def running(sectors=3, **items):
    return nvstore.RunningNV.make(items.get("items", ITEMS), sectors)


def reopened(nv):
    return nvstore.RunningNV(nv.to_bytes())


class Records(unittest.TestCase):
    def test_a_record_byte_for_byte(self):
        record = nvstore.Record(0x2c4, b"\1\2\3")
        # 0xc50f, the address of the second number, and the halfwords from there on
        checksum = 0xc50f + 0x0004 + 0x02c4 + 3 + 0x0201 + 0xff03 & 0xffff
        self.assertEqual(record.to_bytes(PLACE), struct.pack("<4H", 0x2c4, checksum, 0x2c4, 3) + b"\1\2\3\xff")

    def test_the_checksum_depends_on_the_place(self):
        record = nvstore.Record(9, b"same")
        self.assertNotEqual(record.to_bytes(PLACE), record.to_bytes(PLACE + 0x10))
        self.assertEqual(record.to_bytes(PLACE), record.to_bytes(PLACE + 0x10000))      # only the low 16 bits count

    def test_items_without_a_checksum(self):
        self.assertEqual(nvstore.Record(0x4001, b"ab").to_bytes(PLACE)[2:4], b"\xa5\x5a")

    def test_a_wrong_checksum_is_kept_and_does_not_count(self):
        raw = bytearray(running().to_bytes())
        at = raw.index(b"made up!")
        raw[at] ^= 1
        found = nvstore.RunningNV(bytes(raw))
        self.assertNotIn(9, found.items())
        self.assertEqual(found.to_bytes(), raw)

    def test_a_number_that_is_too_high_does_not_count(self):
        nv = running()
        nv.sectors[1].records.append(nvstore.Record(nvstore.LAST_ITEM + 1, b"x"))
        self.assertEqual(reopened(nv).items(), ITEMS)
        with self.assertRaises(nvstore.Bad):
            nv.write(nvstore.LAST_ITEM + 1, b"x")
        with self.assertRaises(nvstore.Bad):
            nv.write(0, b"x")


class RoundTrip(unittest.TestCase):
    def test_any_bytes_come_back(self):
        rnd = random.Random(53)
        for i in range(12):
            raw = bytearray(running().to_bytes())
            for _ in range(1 << i):
                raw[rnd.randrange(len(raw))] = rnd.randrange(256)
            self.assertEqual(nvstore.RunningNV(bytes(raw)).to_bytes(), raw)
        raw = rnd.randbytes(3 * SECTOR)
        self.assertEqual(nvstore.RunningNV(raw).to_bytes(), raw)
        self.assertEqual(nvstore.FixedNV(raw[:SECTOR]).to_bytes(), raw[:SECTOR])
        self.assertEqual(nvstore.Parameters(raw[:SECTOR]).to_bytes(), raw[:SECTOR])

    def test_deleted_odd_and_cut_off_records(self):
        nv = running()
        nv.write(0x2c4, b"other")
        nv.delete(0xdb1)
        sector = nv.sectors[1]
        sector.records[0].padding = None
        sector.records.append(nvstore.Record(0x2c5, b"\7", padding=b"\0"))
        sector.records.append(nvstore.Record(0xffff, b"half a rec", checksum=0xffff))
        raw = nv.to_bytes()
        found = nvstore.RunningNV(raw)
        self.assertEqual(found.to_bytes(), raw)
        self.assertEqual([r.number for r in found.sectors[1].records][-1], 0xffff)
        self.assertEqual(found.items(), {9: ITEMS[9], 0x2c4: b"other", 0x2c5: b"\7", 0x547: ITEMS[0x547]})

    def test_a_flash_changes_only_where_the_storage_is(self):
        rnd = random.Random(1)
        flash = bytearray(rnd.randbytes(nvstore.FLASH_SIZE))
        flash[nvstore.FIXED:nvstore.RUNNING] = nvstore.FixedNV.make({5: b"made up!"}).to_bytes()
        flash[nvstore.RUNNING:] = nvstore.RunningNV.make(ITEMS).to_bytes()
        flash = bytes(flash)
        storage = nvstore.Storage(flash)
        self.assertEqual(storage.to_flash(), flash)
        storage.running.write(9, b"changed!")
        storage.fixed.write(5, b"replaced")
        changed = storage.to_flash()
        self.assertEqual(changed[:nvstore.FIXED], flash[:nvstore.FIXED])
        self.assertEqual(nvstore.Storage(changed).running.read(9), b"changed!")
        self.assertEqual(nvstore.Storage(changed).fixed.read(5), b"replaced")

    def test_sizes_are_checked(self):
        for what, size in ((nvstore.Storage, 100), (nvstore.RunningNV, SECTOR), (nvstore.RunningNV, 2 * SECTOR + 1),
                           (nvstore.FixedNV, 100), (nvstore.Parameters, 100)):
            with self.assertRaises(nvstore.Bad):
                what(bytes(size))


class Writing(unittest.TestCase):
    def test_a_change_adds_a_record_and_deletes_the_old_one(self):
        nv = running()
        old = nv.places[0x2c4]
        nv.write(0x2c4, b"new")
        self.assertEqual((old.number, old.item, old.data), (0, 0x2c4, b"odd"))
        self.assertEqual(reopened(nv).items(), {**ITEMS, 0x2c4: b"new"})

    def test_the_spare_sector_stays_empty(self):
        nv = running()
        self.assertEqual(nv.spare.records, [])
        self.assertEqual(nv.spare.to_bytes()[-2:], b"\xaa\x55")

    def test_which_sector_is_chosen(self):
        nv = running(5, items={})
        ranks = [(3, 0, 0), (1, 10, 4), (1, 4, 4), (1, 4, 100)]      # erases, waste, used beside it
        for sector, (rank, waste, used) in zip(nv.sectors[1:], ranks):
            sector.rank = rank
            sector.records = [nvstore.Record(1, bytes(waste), number=0), nvstore.Record(1, bytes(used))]
        self.assertIs(nv.chosen(20), nv.sectors[4])         # least erased, least waste, fullest
        nv.sectors[4].state = 0
        self.assertIs(nv.chosen(20), nv.sectors[3])
        nv.sectors[3].rest = b"?"
        self.assertIs(nv.chosen(20), nv.sectors[2])

    def test_a_full_sector_is_cleaned(self):
        nv = running(2, items={1: b"kept"})
        for i in range(400):
            nv.write(2, bytes([i & 0xff]) * 200)
        self.assertEqual(reopened(nv).items(), {1: b"kept", 2: bytes([399 & 0xff]) * 200})
        self.assertGreater(nv.sectors[1].erases, 1)
        self.assertEqual(nv.spare.mark, 0)

    def test_no_room(self):
        nv = running(2, items={1: bytes(20000)})
        before = nv.to_bytes()
        with self.assertRaises(nvstore.Bad):
            nv.write(2, bytes(20000))
        self.assertEqual(nvstore.RunningNV(before).items(), reopened(nv).items())

    def test_when_a_cleaning_is_due(self):
        nv = running(3, items={})
        self.assertFalse(nv.due())
        for sector in nv.sectors[1:]:
            sector.records = [nvstore.Record(1, bytes(0x6100))]
        self.assertFalse(nv.due())                          # room is short, but there is nothing to free
        nv.sectors[1].records.append(nvstore.Record(1, bytes(2), number=0))
        self.assertTrue(nv.due())
        nv = running(3, items={})
        nv.sectors[1].records = [nvstore.Record(1, bytes(0x6002), number=0)]
        self.assertTrue(nv.due())                           # more than three quarters of a sector
        nv.sectors[1].records = [nvstore.Record(1, bytes(0x5f00), number=0)]
        self.assertFalse(nv.due())

    def test_a_start_counts_one_erase_more(self):
        nv = running(4, items={})
        nv.start()
        nv.sectors[1].records = nv.sectors[2].records = [nvstore.Record(1, bytes(4))]
        nv.sectors[1].erase()                               # once since the start: as its count says
        nv.sectors[2].erases = nv.sectors[3].erases = 1
        nv = reopened(nv)
        nv.start()
        self.assertEqual([s.rank for s in nv.sectors[1:]], [2, 2, 2])
        nv.sectors[3].erase()
        self.assertEqual((nv.sectors[3].erases, nv.sectors[3].rank), (2, 2))


class PowerCuts(unittest.TestCase):
    def dirty(self):
        nv = running()
        nv.write(9, b"made it!")
        nv.write(9, b"again up")
        return nv

    def test_a_cleaning_can_be_cut_off_anywhere(self):
        wanted, steps, n = self.dirty().items(), [], 0
        while True:
            nv = self.dirty()
            cleaning = nv.cleaning(nv.worst())
            done = [next(cleaning, None) for _ in range(n)]
            if None in done:
                break
            found = reopened(nv)
            found.start()
            self.assertEqual(found.items(), wanted, done[-1:])
            self.assertEqual(reopened(found).items(), wanted, done[-1:])
            self.assertEqual(found.spare.records, [])
            steps, n = done, n + 1
        self.assertEqual([s for s in steps if s != "moved"], ["begun", "copied", "erased", "done"])

    def test_an_item_changed_in_a_cleaning_can_fall_back(self):
        """The firmware's own weak spot: the record in the sector that is cleaned stays when the
        copy of it is deleted, and counts again if the copy is never finished."""
        nv = running(4, items={})
        nv.write(9, b"old", nv.sectors[2])
        cleaning = nv.cleaning(nv.sectors[2])
        self.assertEqual([next(cleaning), next(cleaning)], ["begun", "moved"])
        nv.write(9, b"new", nv.sectors[1])
        self.assertEqual(nv.read(9), b"new")
        nv = reopened(nv)
        nv.start()
        self.assertEqual(nv.read(9), b"old")

    def test_a_write_can_be_cut_off(self):
        nv = running()
        nv.sectors[1].records.append(nvstore.Record(0xffff, b"half", checksum=0xffff))
        nv = reopened(nv)
        nv.start()
        self.assertEqual(nv.items(), ITEMS)
        self.assertEqual(nv.sectors[1].records[-1].number, 0)

    def test_the_later_of_two_records_counts(self):
        nv = running()
        nv.sectors[2].records.append(nvstore.Record(9, b"later on"))
        nv = reopened(nv)
        self.assertEqual(nv.read(9), b"later on")
        nv.start()
        self.assertEqual(sum(r.counts and r.item == 9 for s in nv.sectors for r in s.records), 1)
        self.assertEqual(nv.read(9), b"later on")

    def test_a_sector_whose_erasing_was_cut_off_is_erased(self):
        nv = running()
        nv.sectors[2].records, nv.sectors[2].state = [nvstore.Record(9, b"left over")], 0
        self.assertEqual(reopened(nv).items(), ITEMS)
        nv.start()
        self.assertEqual((nv.sectors[2].records, nv.sectors[2].state), ([], nvstore.IN_USE))

    def test_a_sector_with_nothing_that_counts_is_erased(self):
        nv = running()
        nv.sectors[2].records = [nvstore.Record(9, b"left over", number=0)]
        nv.start()
        self.assertEqual((nv.sectors[2].records, nv.sectors[2].erases), ([], 1))


class Fixed(unittest.TestCase):
    def test_a_sector_byte_for_byte(self):
        raw = nvstore.FixedNV.make({5: b"made up!", 0x258: b"\1"}, number=7, product=b"90PS").to_bytes()
        first = struct.pack("<H2H8s2HB3x", 7, 5, 8, b"made up!", 0x258, 1, 1)
        self.assertEqual(raw[2:2 + len(first)], first)
        self.assertEqual(struct.unpack_from("<H", raw)[0], nvstore.crc16(first))
        self.assertEqual(raw[2 + len(first):nvstore.PRODUCT].strip(b"\xff"), b"")
        self.assertEqual(raw[nvstore.PRODUCT:][:4], b"90PS")
        self.assertEqual(struct.unpack("<4H", raw[-8:]),
                         (2 + len(first), nvstore.crc16(raw[nvstore.PRODUCT:-8]), nvstore.PRODUCT, nvstore.DONE))

    def test_the_checksum(self):
        self.assertEqual(nvstore.crc16(b"123456789"), 0xbb3d)       # the check value of CRC-16/ARC

    def test_a_change_makes_the_checksum_again(self):
        fixed = nvstore.FixedNV.make({5: b"made up!"})
        fixed.write(5, b"replaced")
        again = nvstore.FixedNV(fixed.to_bytes())
        self.assertEqual((again.checksum, again.read(5)), (None, b"replaced"))
        for item, data in ((5, b"short"), (6, b"replaced")):
            with self.assertRaises(nvstore.Bad):
                fixed.write(item, data)

    def test_what_is_wrong_is_kept(self):
        raw = bytearray(nvstore.FixedNV.make({5: b"made up!"}).to_bytes())
        raw[0] ^= 1
        raw[-8] ^= 1
        raw[0x100] = 1
        self.assertEqual(nvstore.FixedNV(bytes(raw)).to_bytes(), raw)

    def test_the_first_of_two_items_is_found(self):
        fixed = nvstore.FixedNV.make({5: b"one"})
        fixed.list.append(nvstore.Fixed(5, b"two"))
        self.assertEqual(nvstore.FixedNV(fixed.to_bytes()).read(5), b"one")

    def test_the_stations(self):
        product = nvstore.ProductInfo(b"\0" * nvstore.PRODUCT_SIZE)
        product["stations"], product["station_names"] = b"\2\0\0\0", b"FIRST".ljust(10, b"\0") + b"SECOND".ljust(100, b"\0")
        product["result"] = b"\2\0"
        self.assertEqual(product.stations(), [(b"FIRST", "not done"), (b"SECOND", "passed")])
        product["one_is_failed"] = b"\1"
        self.assertEqual(product.stations(), [(b"FIRST", "passed"), (b"SECOND", "failed")])
        product["not_done"] = b"\3\0"
        self.assertEqual(product.stations(), [(b"FIRST", "passed"), (b"SECOND", "not done")])
        with self.assertRaises(nvstore.Bad):
            product["result"] = b"\0"

    def test_the_fields_lie_in_the_record(self):
        for what, end in ((nvstore.ProductInfo, nvstore.PRODUCT_SIZE), (nvstore.Parameters, nvstore.Parameters.RECORD)):
            at = 0
            for name, (start, size) in what.FIELDS.items():
                self.assertGreaterEqual(start, at, name)
                at = start + size
            self.assertLessEqual(at, end)


class Catalogue(unittest.TestCase):
    def test_every_item_is_in_one_row(self):
        self.assertEqual(list(nv_items.problems_in(nvstore.catalogue())), [])

    def test_its_text_is_as_the_tool_writes_it(self):
        self.assertEqual(nvstore.CATALOGUE.read_text(encoding="utf-8"), nv_items.render(nvstore.catalogue()))

    def test_the_functions_of_the_computed_items_are_in_the_ledger(self):
        known = {row.address for row in ledger.load()}
        for address in {*nv_items.COMPUTED, *nv_items.TAKES, *nv_items.ANY, nv_items.RESET, nv_items.GROUP_REGISTER}:
            self.assertIn(f"0x{address:08x}", known)
        for row in nvstore.catalogue():
            for cited in citations.in_text(row.evidence):
                self.assertIn(cited.address, known)

    def test_looking_up(self):
        self.assertEqual(nvstore.row(0x547).name, "contacts")
        self.assertEqual(nvstore.row(0xd16).name, "contacts")
        users = nvstore.user_items()
        self.assertTrue({0x2ee, 0x51b, 0x547, 0xd32, 0xdab} <= set(users))
        self.assertFalse({1, 5, 0x18e, 0xdaa, 0xdb2} & set(users))

    def test_what_is_wrong_is_said(self):
        good = nvstore.Row(1, 1, "1", "", "", "rtc", "state", "inferred", "0x00000001", "", "")
        rest = good._replace(first=2, last=3)
        self.assertEqual(list(nv_items.problems_in([good, rest], 3)), [])
        for bad, words in (([good], "ends at 0x1"), ([good, rest._replace(first=3)], "should start at 0x2"),
                           ([good, rest._replace(owner="")], "no owner"), ([good, rest._replace(holds="?")], "none of"),
                           ([good, rest._replace(owner="unknown")], "so it has an owner"),
                           ([good, rest._replace(seen="yes")], "'yes'")):
            self.assertIn(words, " ".join(nv_items.problems_in(bad, 3)))


def bl(at, to):
    offset = to - at - 4
    return struct.pack("<2H", 0xf000 | offset >> 12 & 0x7ff, 0xf800 | offset >> 1 & 0x7ff)


class Firmware(unittest.TestCase):
    """The search for who uses an item, in made-up code."""
    READ, WRITE = 0x0400d9b6, 0x0400da46
    BASE = READ - 0x9b6

    def code(self, *functions):
        data = bytearray(b"\0" * 0xb00)
        for at, body in functions:
            data[at:at + len(body)] = body
        rows = [ledger.Row(f"0x{self.BASE + at:08x}", "thumb", f"f{at}", "nv", "L1", "") for at, _ in functions]
        return nv_items.Firmware([Segment("kern", self.BASE, 5, bytes(data))], rows)

    def function(self, at, load, target):
        return at, b"\x00\xb5" + load + bl(self.BASE + at + 2 + len(load), target) + b"\x00\xbd"

    def test_a_constant_item(self):
        found = self.code(self.function(0x100, b"\x10\x20", self.READ), self.function(0x200, b"\x11\x20", self.WRITE))
        self.assertEqual(found.problems, [])
        self.assertEqual({c: dict(u) for c, u in found.users.items()},
                         {"readers": {0x10: {self.BASE + 0x100}}, "writers": {0x11: {self.BASE + 0x200}}})

    def test_an_item_that_is_computed(self):
        function = self.function(0x100, b"\x08\x00", self.READ)          # movs r0, r1
        self.assertIn("COMPUTED lacks", " ".join(self.code(function).problems))
        with mock.patch.dict(nv_items.COMPUTED, {self.BASE + 0x100: ([(3, 4), 9], "")}):
            found = self.code(function)
        self.assertEqual((found.problems, set(found.users["readers"])), ([], {3, 4, 9}))
        self.assertEqual(found.computed, {self.BASE + 0x100})

    def test_the_groups_of_the_apps(self):
        sizes = struct.pack("<3H", 9, 10, 0x48)
        user = bytearray(0x1000)
        user[0x40:0x46] = sizes
        user[0xb0a:0xb0c] = b"\x70\x47"
        base = 0x08000000
        # group 1 has three items: movs r0, #1; ldr r1, [pc, #8]; movs r2, #3
        user[0x100:0x108] = b"\x00\xb5\x01\x20\x02\x49\x03\x22"
        user[0x108:0x10c] = bl(base + 0x108, nv_items.GROUP_REGISTER)
        user[0x10c:0x10e] = b"\x00\xbd"
        user[0x110:0x114] = struct.pack("<I", base + 0x40)
        # ldr r0, [pc, #8]: the code of number 2 of group 1
        user[0x200:0x204] = b"\x00\xb5\x02\x48"
        user[0x204:0x208] = bl(base + 0x204, 0x08000b32)
        user[0x208:0x20a] = b"\x00\xbd"
        user[0x20c:0x210] = struct.pack("<I", 1 << 16 | 2)
        rows = [ledger.Row(f"0x{base + at:08x}", "thumb", f"f{at}", "nv", "L1", "") for at in (0x100, 0x200)]
        found = nv_items.Firmware([Segment("user", base, 5, bytes(user))], rows)
        self.assertEqual(found.problems, [])
        self.assertEqual(found.groups, {1: (700, 3, base + 0x40)})
        self.assertEqual(dict(found.users["readers"]), {702: {base + 0x200}})
        self.assertEqual((found.size(702), found.size(701), found.end), (0x48, None, 703))

    def test_the_catalogue_against_the_code(self):
        found = self.code(self.function(0x100, b"\x01\x20", self.READ))
        row = nvstore.Row(1, 1, "4", "", "", "rtc", "state", "", f"0x{self.BASE + 0x100:08x}", "", "")
        with mock.patch.object(nv_items, "COMPUTED", {}):
            self.assertEqual(list(nv_items.against_firmware([row], found)), [])
            self.assertIn("the readers are", " ".join(nv_items.against_firmware([row._replace(readers="")], found)))


class MadeUpPhone(unittest.TestCase):
    def test_the_keys(self):
        self.assertEqual(nv_items.keys("s:1500 dx2 5"), ("10000:select,11500:down,12400:down,13300:5", 15700))
        for text, items in nv_items.DONE.values():
            self.assertTrue(options.parse_keys(nv_items.keys(text)[0]))
            self.assertTrue(items <= set(range(1, nvstore.LAST_ITEM + 1)))

    def test_nothing_of_the_owner_is_left(self):
        flash = bytearray(b"\xff" * nvstore.FLASH_SIZE)
        owner = {item: b"private!" for item in nv_items.MADE_UP}
        flash[nvstore.FIXED:nvstore.RUNNING] = nvstore.FixedNV.make(owner, product=b"private!" * 32).to_bytes()
        flash[nvstore.RUNNING:] = nvstore.RunningNV.make({0x547: b"private!"}).to_bytes()
        made = nv_items.made_up(bytes(flash)).to_flash()
        self.assertNotIn(b"private!", made[nvstore.FIXED:])
        self.assertEqual(nvstore.Storage(made).running.items(), {})


if __name__ == "__main__":
    unittest.main()
