#!/usr/bin/env python3
"""Tests of the owner's records (records.py), of docs/records.csv and of what
tools/user_records.py says of them. Every text, name and number here is made
up: a real phone's records are its owner's. tools/user_records.py check
compares the same with the firmware, your dump and the emulated phone.

usage: .venv/bin/python -I tests/test_records.py   (make unit)
"""
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import nvstore  # noqa: E402
import records  # noqa: E402
import user_records  # noqa: E402
from records import Packet, Phone, split, whole  # noqa: E402

TIME = bytes.fromhex("22213181540022")
SENDER = Phone("15550100123", 0x91)


def received(text, reference=1, **fields):
    return [p._replace(kind=records.DELIVER, first=p.first & records.HEADER | 4, validity=b"", times=(TIME,), address=SENDER)
            for p in split(text, reference, **fields)]


class RoundTrip(unittest.TestCase):
    def test_any_bytes_come_back(self):
        rng = random.Random(54)
        for kind in records.KINDS_OF_ITEMS:
            for n in range(40):
                size = kind.layout.size
                data = rng.randbytes(size) if n % 2 else bytes(rng.choice((0, 0, 0, 1, 2, rng.randrange(256))) for _ in range(size))
                with self.subTest(kind.name, n=n):
                    self.assertEqual(kind.write(kind.read(data)), data)

    def test_an_empty_record_is_all_values(self):
        for kind in records.KINDS_OF_ITEMS:
            values = kind.read(bytes(kind.layout.size))
            self.assertEqual(records.irregular(values), 0, kind.name)
            self.assertEqual(kind.write(kind.make()), bytes(kind.layout.size), kind.name)

    def test_bytes_behind_a_text_stay_until_it_changes(self):
        note = records.of(0xdab)
        data = bytearray(note.write(note.make(text="made up")))
        data[40:44] = b"rest"
        values = note.read(data)
        self.assertEqual((values["text"], records.irregular(values)), ("made up", 1))
        self.assertEqual(note.write(values), data)
        values["text"] = "another"
        self.assertEqual(note.write(values), note.write(note.make(text="another")))

    def test_what_does_not_fit(self):
        contact, note = records.of(0x547), records.of(0xdab)
        for bad in (lambda: note.write(note.make(text="x" * 37)), lambda: contact.make(name="x" * 21),
                    lambda: contact.make(name="\u0928" * 11), lambda: contact.make(phone=Phone("5" * 41)),
                    lambda: contact.make(surname="x"), lambda: contact.write({"number": 1}), lambda: contact.read(b"short"),
                    lambda: records.of(0xda0).layout.fields["name"][1].write("x" * 27)):
            with self.assertRaises(ValueError):
                bad()

    def test_make_takes_the_first_entries_of_a_list(self):
        kind = records.of(0x2ed)
        lists = kind.read(kind.write(kind.make(count=1, lists=[dict(members_count=1, name="Friends", members=[
            dict(number="5550108", name="Made-up Ben")])])))["lists"]
        self.assertEqual(len(lists), 6)
        self.assertEqual((lists[0]["name"], lists[0]["members"][0]["number"], lists[1]["name"]), ("Friends", "5550108", ""))


class Layouts(unittest.TestCase):
    """Where the fields are, byte by byte: a made-up record against the layout that the firmware's code has."""

    def test_a_contact(self):
        kind = records.of(0x547)
        data = kind.write(kind.make(number=3, storage=1, groups=5, number_kind=1, phone=Phone.of("+15550100"), name="Asha"))
        self.assertEqual(data.hex(" "), "03 00 01 00 05 00 00 00 00 01 04 11 51 55 10 00" + " 00" * 16 + " 00 04 41 73 68 61"
                         + " 00" * 18)
        data = kind.write(kind.make(name="\u0928\u092e"))
        self.assertEqual(data[0x20:0x28].hex(" "), "01 04 28 09 2e 09 00 00")

    def test_a_call(self):
        kind = records.of(0x51b)
        data = kind.write(kind.make(calls=[dict(sim=0, has_number=1, number="555", type=1, plan=1, times=[0x11223344],
                                                durations=[65], times_count=2, log=records.RECEIVED, place=7, emergency=1)]))
        self.assertEqual(len(data), 10 * 0x84)
        self.assertEqual({n: b for n, b in enumerate(data) if b},
                         {4: 1, 5: 2, 6: 0x55, 7: 0xf5, 0x1c: 1, 0x20: 1, 0x24: 0x44, 0x25: 0x33, 0x26: 0x22, 0x27: 0x11,
                          0x4c: 65, 0x78: 1, 0x7a: 2, 0x7c: 2, 0x80: 7})

    def test_an_alarm(self):
        kind = records.of(0xd31)
        data = kind.write(kind.make(alarms=[{}, dict(used=1, on=1, kind=1, time=dict(hour=6, minute=45), repeat=2, days=0x3e,
                                                     next=dict(year=2023, month=1, day=2))]))
        self.assertEqual({n - 0x24: b for n, b in enumerate(data) if b},
                         {0: 1, 1: 1, 8: 1, 0x12: 6, 0x13: 45, 0x14: 0xe7, 0x15: 7, 0x16: 1, 0x17: 2, 0x1c: 2, 0x20: 0x3e})

    def test_a_message(self):
        kind = records.of(0x2ee)
        data = kind.write(kind.make(state=records.SENT, reference=9, centre=Phone("15550100", 0x91),
                                    packet=split("hello", address=Phone("5550101", 0x81))[0],
                                    written=dict(year=22, month=12, day=31, hour=18, minute=45, second=1, zone=2)))
        self.assertEqual(data[:0x12].hex(" "), "00 00 00 00 04 09 05 91 51 55 10 00 00 00 00 00 00 00")
        self.assertEqual(data[0x12:0x25].hex(" "), "11 00 07 81 55 05 01 f1 00 00 0b 05 e8 32 9b fd 06 00 00")
        self.assertEqual(data[0xdf:].hex(" "), "16 0c 1f 12 2d 01 02 00 00")

    def test_a_profile(self):
        kind = records.of(0xd9d)
        data = kind.write(kind.make(name="Mine", ringing_way=4, ringing_tone=dict(tone=3), message_tone=dict(tone=7),
                                    keys_silent=1, own=1, warning_tones=1))
        self.assertEqual({n: b for n, b in enumerate(data) if b},
                         {7: 4, 0x12: 0x4d, 0x14: 0x69, 0x16: 0x6e, 0x18: 0x65, 0x46: 4, 0x4c: 3, 0x54: 7, 0x261: 1, 0x263: 1,
                          0x264: 1})

    def test_the_others_that_have_no_counterpart(self):
        kind = records.of(0x4e2)
        data = kind.write(kind.make(text="up", topic=50, read=1, sim=1, time=dict(hour=9, minute=5),
                                    date=dict(day=30, month=12, year=2022)))
        self.assertEqual({n: b for n, b in enumerate(data) if b},
                         {0: 0x75, 2: 0x70, 0xae8: 2, 0xaeb: 5, 0xaec: 9, 0xaee: 30, 0xaef: 12, 0xaf0: 0xe6, 0xaf1: 7,
                          0xaf4: 50, 0xaf6: 1, 0xaf8: 1})
        self.assertEqual(records.of(0x4ed).make(name="FM", frequency=9870)["frequency"], 9870)

    def test_the_security_code(self):
        value = records.code_hash("12345")
        self.assertTrue(value and b"\0" not in value)
        kind = records.of(0xd94)
        data = kind.write(kind.make(asked=1, hash=value))
        self.assertEqual((data[0], data[1:1 + len(value)], data[0x22]), (1, value, len(value)))
        self.assertEqual(kind.read(data)["hash"], value)
        code = next(str(n) for n in range(10000, 99999) if len(records.code_hash(str(n))) < 32)     # cut at a zero byte
        self.assertEqual(kind.read(kind.write(kind.make(hash=records.code_hash(code))))["hash"], records.code_hash(code))

    def test_an_item_without_fields_of_its_own(self):
        kind = records.of(0xe)
        self.assertEqual([name for _, _, name in records.fields(kind.layout)], ["unknown_0"])
        self.assertIsNone(records.of(0x2c0))


    def test_a_text_without_a_size(self):
        """The text of an assertion takes what is left of its item."""
        kind = records.of(0x19b)
        for data in (b"\x07\x01", b"\x07\x01made up", b"\x07\x01\0\xff" * 9):
            values = kind.read(data)
            self.assertEqual((values["number"], values["text"].encode("latin-1")), (0x107, data[2:]))
            self.assertEqual(kind.write(values), data)
        self.assertRaises(ValueError, kind.read, b"\7")
        self.assertRaises(ValueError, records.Layout, ("text", records.Rest()), ("more", records.U8))

    def bytes_of(self, item, **fields):
        kind = records.of(item)
        return {n: b for n, b in enumerate(kind.write(kind.make(**fields))) if b}

    def test_what_the_phone_can_do(self):
        self.assertEqual(self.bytes_of(3, revision=1, early_classmark=2, service_version=3, classmark_3=4, service_prompt=5,
                                       text_telephone=6, ciphers=[7], bands=[8, 9, 0, 10, 11, 12], power_classes=[13, 14, 15, 16],
                                       packet_class=17, packet_2_class=18, half_rate=19, speech=[20, 0, 0, 0, 21], data=[22],
                                       commands_when_charging=23, quiet_start=24, camp_a8=25, camp_aa=26, camp_ac=27),
                         {0: 1, 1: 2, 4: 3, 8: 4, 0xc: 5, 0x17: 6, 0x18: 7, 0x29: 8, 0x2a: 9, 0x2c: 10, 0x2d: 11, 0x2e: 12,
                          0x33: 13, 0x34: 14, 0x35: 15, 0x36: 16, 0x3b: 17, 0x3f: 18, 0x44: 19, 0x46: 20, 0x4a: 21, 0x4b: 22,
                          0x52: 23, 0x7a: 24, 0xa8: 25, 0xaa: 26, 0xac: 27})

    def test_small_ones_of_the_protocol_stack(self):
        self.assertEqual(self.bytes_of(0x13, rest_check=1, repeats_check=2, band_indicators=3), {4: 1, 6: 2, 7: 3})
        self.assertEqual(self.bytes_of(0x1c, on=1, bands=[dict(below=2, bonus=3), {}, {}, dict(below=4, bonus=5)]),
                         {0: 1, 1: 2, 2: 3, 7: 4, 8: 5})
        self.assertEqual(self.bytes_of(0x1c5, ring_twice=1, answerer_shown=2, serial_mode=3, echo=4, registration_told=5,
                                       errors=6, events=0x708), {0: 1, 2: 2, 4: 3, 6: 4, 7: 5, 9: 6, 10: 8, 11: 7})
        self.assertEqual(self.bytes_of(0x1e7, count=2, places=[4, 3, 2, 1], usim_test=5, flags=6),
                         {0: 2, 4: 4, 5: 3, 6: 2, 7: 1, 8: 5, 0x14: 6})
        self.assertEqual(self.bytes_of(0xd5c, milliseconds=0x201, when=3), {0: 1, 1: 2, 4: 3})

    def test_the_payments(self):
        kind = records.of(0x2d4)
        data = kind.write(kind.make(size=0x450, count=5, payments=[{}, dict(time=9, transaction="AB", reference="1", to="made@up",
                                                                             amount="7", status="Pending", text="none")],
                                    oldest=dict(text="y" * 39)))
        one = data[8 + 0xdc:][:0xdc]
        self.assertEqual({n: b for n, b in enumerate(data[:8 + 0xdc]) if b}, {0: 0x50, 1: 4, 4: 5})
        self.assertEqual({at: one[at:at + 2] for at in (0, 4, 0x1d, 0x32, 0x8e, 0x97, 0xb1)},
                         {0: b"\t\0", 4: b"AB", 0x1d: b"1\0", 0x32: b"ma", 0x8e: b"7\0", 0x97: b"Pe", 0xb1: b"no"})
        self.assertEqual((data[-40:], len(data)), (b"\0" + b"y" * 39, 0x450))

    def test_the_account(self):
        data = self.bytes_of(0x2d5, servers=["1", "2"], help=[dict(number="3", address="4"), dict(number="5", address="6")],
                             registered=7, sim=8, subscriber="9", account=dict(sim=10, subscriber="a", address="b", status="c",
                                                                               pin_set="Y", pin_kind="d", bank="e", bank_account="f"))
        self.assertEqual(data, {4: 0x31, 0x14: 0x32, 0x24: 0x33, 0x34: 0x34, 0x5d: 0x35, 0x6d: 0x36, 0x96: 7, 0x97: 8, 0xb8: 0x39,
                                0xd0: 10, 0xdc: 0x61, 0x112: 0x62, 0x140: 0x63, 0x17d: 0x59, 0x18a: 0x64, 0x197: 0x65, 0x1c0: 0x66})


class SimLock(unittest.TestCase):
    """Where the SIM lock's fields are. Nothing here is of a real phone."""

    def test_the_record_of_the_factory(self):
        layout = records.LOCK_RECORD
        self.assertEqual(layout.size, nvstore.Parameters.RECORD)
        for name, (at, size) in nvstore.Parameters.FIELDS.items():
            self.assertEqual((layout.fields[name][0], layout.fields[name][1].size), (at, size), name)
        network = dict(country=234, network=5, digits=2)
        values = layout.make(settings_size=0x14ec, settings=dict(
            sims=1, locks=3, tries=9, networks=dict(count=1, entries=[network]),
            network_subsets=dict(count=1, entries=[dict(network=network, more=[6, 7])]), corporates=dict(count=2),
            cards=dict(count=1, entries=[dict(length=8, subscriber=bytes(range(1, 9)))])))
        data = layout.write(values)
        self.assertEqual({n: b for n, b in enumerate(data[0x494:]) if b}, {
            0: 1, 0xc: 3, 0x10: 9, 0x14: 1, 0x16: 234, 0x18: 5, 0x1a: 2, 0x17e: 1, 0x180: 234, 0x182: 5, 0x184: 2, 0x186: 6, 0x187: 7,
            0x542: 2, 0x724: 1, 0x725: 8, **{0x726 + n: n + 1 for n in range(8)}})
        rng = random.Random(193)
        for _ in range(5):
            data = rng.randbytes(layout.size)
            self.assertEqual(layout.write(layout.read(data)), data)

    def test_the_state(self):
        state, codes = records.of(0x1f1), records.of(0x1f2)
        data = state.write(state.make(locks=0x11, tried=[dict(wrong=1, wait=2), {}, {}, {}, dict(wrong=3, wait=4)], number_length=8,
                                      number="12345678"))
        self.assertEqual({n: b for n, b in enumerate(data[:0x30]) if b}, {0: 0x11, 4: 1, 8: 2, 0x24: 3, 0x28: 4, 0x2c: 8})
        self.assertEqual((data[0x30:0x38], len(data)), (b"12345678", 104))
        data = codes.write(codes.make(sims=1, code_way=2, codes=[{}, dict(length=16, code=bytes(range(16)))]))
        self.assertEqual({n: b for n, b in enumerate(data) if b}, {0: 1, 8: 2, 0x1d: 16, **{0x1e + n: n for n in range(1, 16)}})


class Numbers(unittest.TestCase):
    def test_digits(self):
        self.assertEqual(records.packed_digits("5550100"), bytes.fromhex("550501f0"))
        for digits in ("", "1", "12", "*100#", "0123456789*#PW+"):
            self.assertEqual(records.digits_of(records.packed_digits(digits)), digits)

    def test_with_a_plus(self):
        self.assertEqual((str(Phone.of("+15550100")), str(Phone.of("5550100"))), ("+15550100", "5550100"))

    def test_names_of_a_card(self):
        field = records.CardName(20)
        for name in ("Asha", "\u20ac 5", "\u0928\u092e\u0942\u0928\u093e", ""):
            self.assertEqual(field.read(field.write(name)), name)
        self.assertEqual(field.write("\u0928")[:3].hex(), "800928")


class Texts(unittest.TestCase):
    def test_seven_bits(self):
        self.assertEqual(records.packed(records.septets_of("hellohello")).hex(), "e8329bfd4697d9ec37")
        self.assertEqual(records.text_of(records.unpacked(bytes.fromhex("e8329bfd4697d9ec37"), 10)), "hellohello")

    def test_every_character(self):
        self.assertEqual(len(records.GSM), 128)
        text = records.GSM.replace("\x1b", "") + "".join(records.GSM_MORE.values())
        self.assertEqual(records.text_of(records.septets_of(text)), text)
        self.assertEqual(records.septets_of("[\u20ac"), [0x1b, 60, 0x1b, 101])
        with self.assertRaises(ValueError):
            records.septets_of("\u20b9")

    def test_which_alphabet(self):
        for coding, kept in {0x00: 0, 0x04: 1, 0x08: 2, 0x0c: 0, 0x11: 0, 0x18: 2, 0xc8: 0, 0xd0: 0, 0xe0: 2, 0xf1: 0,
                             0xf5: 1}.items():
            self.assertEqual(records.alphabet(coding), kept, hex(coding))


class Packets(unittest.TestCase):
    def back(self, packet):
        data = records.packet_bytes(packet)
        self.assertEqual(records.packet_of(data), (packet, len(data)))
        return data

    def test_a_received_one(self):
        packet, = received("Made up")
        self.assertEqual(self.back(packet).hex(), "040b915155100021f30000" + TIME.hex() + "07" + records.packed(
            records.septets_of("Made up")).hex())

    def test_the_other_kinds(self):
        self.back(split("\u0928\u092e\u0942\u0928\u093e", address=SENDER)[0])
        self.back(Packet(records.REPORT, 2, 9, SENDER, 0, 0, b"", (TIME, TIME), 0))
        self.back(Packet(first=1, validity=b"", coding=4, text=b"\0\1data"))
        self.back(Packet(first=0x19, validity=TIME, text="until then"))

    def test_a_sender_with_a_name(self):
        self.back(received("Hi")[0]._replace(address=Phone("MadeUp", 0xd0)))

    def test_a_header_in_front_of_seven_bits(self):
        packet = received("x" * 200, 7)[1]
        data = self.back(packet)
        self.assertEqual(packet.part, (7, 2, 2))
        self.assertIn(bytes.fromhex("050003070202"), data)
        long = packet._replace(header=((records.LINKED_16, bytes([1, 2, 3, 1])),), text="ab")
        self.back(long)
        self.assertEqual(long.part, (0x102, 3, 1))
        other = packet._replace(header=((0x25, b"\x06"),), text=[1, 2, 3])      # Hindi in seven bits: no table for it here
        self.back(other)

    def test_what_is_none_stays_bytes(self):
        field = records.Tpdu()
        for data in (b"\3" * 175, b"\1" + b"\xff" * 174):
            self.assertIsInstance(field.read(data), bytes)
            self.assertEqual(field.write(field.read(data)), data)
        self.assertIsNone(field.read(bytes(175)))


class Splitting(unittest.TestCase):
    def sizes(self, text):
        return [len(p.text) for p in split(text)]

    def test_where(self):
        self.assertEqual(self.sizes("x" * 160), [160])
        self.assertEqual(self.sizes("x" * 161), [153, 8])
        self.assertEqual(self.sizes("\u0928" * 70), [70])
        self.assertEqual(self.sizes("\u0928" * 71), [67, 4])
        self.assertEqual(self.sizes("x" * 307), [153, 153, 1])

    def test_a_sign_of_two_codes(self):
        self.assertEqual(self.sizes("x" * 158 + "\u20ac"), [159])
        self.assertEqual(self.sizes("x" * 159 + "\u20ac"), [153, 7])
        self.assertEqual(self.sizes("x" * 152 + "\u20ac" + "x" * 20), [152, 21])
        self.assertEqual(self.sizes("x" * 66 + "\U0001f600" + "\u0928" * 3), [66, 4])

    def test_together_again(self):
        text = "Made-up text, longer than one. " * 12
        parts, other = split(text, 5), split("alone")
        self.assertEqual({p.part[:2] for p in parts}, {(5, len(parts))})
        self.assertEqual([t for t, _ in whole([*reversed(parts), *other])], [text, "alone"])
        self.assertEqual(whole(parts[1:])[0][0], None)
        self.assertTrue(all(len(records.packet_bytes(p)) <= records.Tpdu.size for p in parts))

    def test_too_long(self):
        with self.assertRaises(ValueError):
            split("x" * (255 * 153 + 1))


class Table(unittest.TestCase):
    """docs/records.csv and what tools/user_records.py finds."""

    def setUp(self):
        self.lines = user_records.table()

    def test_every_field_is_there(self):
        self.assertEqual(list(user_records.against_layouts(self.lines)), [])
        self.assertEqual(list(user_records.against_catalogue(nvstore.catalogue())), [])

    def test_what_is_wrong_is_found(self):
        for change, words in ((dict(offset="0x004"), "other fields"), (dict(seen=""), "neither"), (dict(seen="seen"), "'seen'"),
                              (dict(evidence="a guess"), "cites no address"), (dict(what=""), "says nothing"),
                              (dict(records="nobody"), "which records.py lacks")):
            line = {**self.lines[0], **change}
            self.assertIn(words, " ".join(user_records.against_layouts([line, *self.lines[1:]])))
        row = nvstore.row(0x547)
        rest = [r for r in nvstore.catalogue() if r.first != 0x547]
        self.assertIn("not contacts of 56", " ".join(user_records.against_catalogue([row._replace(size="57"), *rest])))
        self.assertIn("no row 0x547", " ".join(user_records.against_catalogue(rest)))

    def test_the_count_says_nothing_of_the_contents(self):
        kind, secret = records.of(0x547), "Made-Up Name"
        contact = kind.write(kind.make(number=1, storage=1, name=secret, phone=Phone("5550100")))
        running = nvstore.RunningNV.make({0x547: contact, 0x548: contact}, 3)
        running.delete(0x548)
        counts = user_records.counted(running)
        self.assertEqual(counts, {"contacts": user_records.Count(1, 1, 2, 0)})
        said = " ".join(user_records.summary(self.lines, counts))
        self.assertIn("contacts", said)
        self.assertNotIn(secret, said)
        self.assertNotIn("5550100", said)
        self.assertEqual(list(user_records.against_dump(counts)), [])
        bad = {"contacts": user_records.Count(2, 0, 1, 1)}
        self.assertEqual(len(list(user_records.against_dump(bad))), 2)
        factory = {"sound_table_2": user_records.Count(1, 0, 1, 1)}
        self.assertEqual(list(user_records.against_dump(factory)), [])

    def test_the_alphabet(self):
        first = records.GSM.encode("utf-16-le")
        more = "".join(records.GSM_MORE.get(n, " ") if n != 10 else " " for n in range(128)).encode("utf-16-le")
        memory = {user_records.ALPHABET: first, user_records.ALPHABET_MORE: more}
        self.assertEqual(list(user_records.against_alphabet(lambda a, n: memory[a])), [])
        self.assertEqual(len(list(user_records.against_alphabet(lambda a, n: bytes(256)))), 2)

    def test_the_shown_records_can_be_written(self):
        for name, show in user_records.SHOWS.items():
            for item, values in show.items.items():
                kind = records.of(item)
                self.assertEqual(len(kind.write(kind.make(**values))), kind.layout.size, name)


if __name__ == "__main__":
    unittest.main()
