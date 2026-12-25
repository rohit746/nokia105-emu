#!/usr/bin/env python3
"""Tests for the made-up SIM card, Card of simcard.py, spoken to byte by byte
as the phone does. No firmware dump needed.

usage: .venv/bin/python -I tests/test_simcard.py [-v]   (or: make unit)

What the firmware does with it is tools/sim_runs.py's to check. TestCard, and
sim.py in front of both, are in test_units.py.
"""
import csv
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import records  # noqa: E402
import simcard  # noqa: E402
from simcard import Card, element, elements, entry, typed  # noqa: E402

GSM, TELECOM, ADN, FDN, SMS, LAST, IMSI, LOCI = (
    bytes.fromhex(name) for name in ("7f20", "7f10", "6f3a", "6f3b", "6f3c", "6f44", "6f07", "6f7e"))
CONTACT = len(entry("", "1"))


class CardCase(unittest.TestCase):
    def setUp(self):
        self.card = Card()
        self.card.reset()

    def ask(self, instruction, p1=0, p2=0, data=b"", length=0, kind=0xa0):
        """(the data, the status) of the answer to a command."""
        header = bytes([kind, instruction, p1, p2, len(data) or length])
        came = b"".join(self.card.receive(byte) for byte in header)
        if data and len(came) < 2:
            self.assertEqual(came, bytes([instruction]))        # it lets the data follow
            came = b"".join(self.card.receive(byte) for byte in data)
        elif len(came) > 2:
            self.assertEqual(came[0], instruction)
            came = came[1:]
        return came[:-2], came[-2:].hex()

    def status(self, *command, **more):
        return self.ask(*command, **more)[1]

    def choose(self, *names):
        """Selects files in turn: (the response to the last, its status)."""
        for name in names:
            status = self.status(simcard.SELECT, data=name)
        return (self.ask(simcard.GET_RESPONSE, length=int(status[2:], 16))[0] if status[:2] == "9f" else b""), status

    def verify(self, digits="1234", which=1):
        return self.status(simcard.VERIFY, 0, which, typed(digits))

    def record(self, number, mode=4, length=CONTACT):
        return self.ask(simcard.READ_RECORD, number, mode, length=length)


class Files(CardCase):
    def test_answer_to_reset(self):
        """The number of bytes that say what the card is, in the second byte."""
        answer = self.card.reset()
        self.assertEqual((answer[0], answer[1] & 15), (0x3b, len(answer) - 2))

    def test_directories(self):
        """What a directory's status says: its name, how much is in it, that the
        card takes 1.8 V, and the PINs' tries."""
        self.assertEqual(self.choose(b"\x3f\0")[0].hex(), "00001000" "3f00" "01" "0000000000" "09" "31" "02" "01" "04" "00" "838a838a")
        answer, status = self.choose(GSM)
        self.assertEqual((status, answer[4:7], answer[12]), ("9f16", GSM + b"\2", len(answer) - 13))
        self.assertEqual(self.ask(simcard.STATUS, length=7), (answer[:7], "9000"))
        self.assertEqual(self.status(simcard.STATUS, length=40), "6716")

    def test_where_a_name_is_looked_for(self):
        """A file only in the directory that is chosen; a directory also beside and above it."""
        self.assertEqual(self.choose(ADN)[1], "9404")
        self.assertEqual(self.choose(TELECOM, ADN)[1], "9f0f")
        self.assertEqual(self.choose(IMSI)[1], "9404")
        self.assertEqual(self.card.chosen, "3f00/7f10/6f3a")        # as before
        self.assertEqual(self.choose(GSM, IMSI)[1], "9f0f")
        self.assertEqual(self.choose(GSM)[1], "9f16")
        self.assertEqual((self.choose(b"\x3f\0")[1], self.card.directory), ("9f16", "3f00"))
        self.assertEqual(self.choose(b"\x3f")[1], "6702")

    def test_file_status(self):
        """The size, the name, who may read and write, and what the file is made of."""
        self.assertEqual(self.choose(TELECOM, ADN)[0].hex(), "0000" "0640" "6f3a" "04" "00" "11" "ff" "22" "01" "02" "01" "20")
        self.assertEqual(self.choose(LAST)[0][13:], b"\3\x20")
        self.assertEqual(self.choose(GSM, IMSI)[0].hex(), "0000" "0009" "6f07" "04" "00" "14" "ff" "14" "01" "02" "00" "00")

    def test_who_may(self):
        """The card's number is for all, the subscriber's only behind the PIN, and no phone writes it."""
        self.choose(b"\x2f\xe2")
        self.assertEqual(self.ask(simcard.READ_BINARY, length=10)[1], "9000")
        self.assertEqual(self.status(simcard.UPDATE_BINARY, data=b"\0"), "9804")
        self.choose(GSM, IMSI)
        self.assertEqual(self.ask(simcard.READ_BINARY, length=9), (b"", "9804"))
        self.verify()
        self.assertEqual(self.ask(simcard.READ_BINARY, length=9), (bytes.fromhex("080910100000000010"), "9000"))
        self.assertEqual(self.status(simcard.UPDATE_BINARY, data=b"\0"), "9804")
        self.card.reset()
        self.choose(GSM, IMSI)
        self.assertEqual(self.status(simcard.READ_BINARY, length=9), "9804")

    def test_bytes(self):
        self.verify()
        self.assertEqual(self.status(simcard.READ_BINARY, length=1), "9400")
        self.choose(GSM, LOCI)
        self.assertEqual(self.status(simcard.UPDATE_BINARY, 0, 9, b"\1\2"), "9000")
        self.assertEqual(self.ask(simcard.READ_BINARY, 0, 8, length=3), (b"\xfe\1\2", "9000"))
        self.assertEqual(self.status(simcard.UPDATE_BINARY, 0, 10, b"\1\2"), "6700")
        self.assertEqual(self.status(simcard.READ_BINARY, 0, 11, length=1), "6b00")
        self.assertEqual(self.status(simcard.READ_BINARY, 0, 9, length=9), "6702")
        self.assertEqual(self.record(1)[1], "9408")
        self.choose(b"\x3f\0", TELECOM, ADN)
        self.assertEqual(self.status(simcard.READ_BINARY, length=1), "9408")

    def test_records(self):
        """By number, and one after the other: the place stays where it is when there is no other."""
        self.verify()
        self.choose(TELECOM, ADN)
        first, second = (entry(*contact) for contact in simcard.CONTACTS[:2])
        self.assertEqual(self.record(2), (second, "9000"))
        self.assertEqual([self.record(0, 2)[0], self.record(0, 2)[0], self.record(0, 3)[0]], [first, second, first])
        self.assertEqual(self.record(0, 3), (b"", "9402"))
        self.assertEqual(self.record(0), (first, "9000"))       # where it is now
        self.assertEqual((self.record(51)[1], self.record(1, 5)[1], self.record(1, 4, 5)[1]), ("9402", "6b00", "6720"))
        new = entry("Made-up new", "5550109")
        self.assertEqual(self.status(simcard.UPDATE_RECORD, 50, 4, new), "9000")
        self.assertEqual(self.record(50), (new, "9000"))
        self.choose(ADN)
        self.assertEqual(self.record(0, 3), (new, "9000"))      # from the end, when none was read

    def test_cyclic_records(self):
        """What is written is the first record, and the oldest is gone."""
        self.verify()
        self.choose(TELECOM, LAST)
        self.assertEqual(self.status(simcard.UPDATE_RECORD, 1, 4, entry("", "1")), "6b00")
        for n in range(11):
            self.assertEqual(self.status(simcard.UPDATE_RECORD, 0, 3, entry("", str(5550100 + n))), "9000")
        numbers = [entry("", str(5550110 - n)) for n in range(10)]
        self.assertEqual([self.record(n)[0] for n in range(1, 11)], numbers)
        self.choose(LAST)
        self.assertEqual([self.record(0, 2)[0] for _ in range(11)], numbers + numbers[:1])
        self.assertEqual(self.record(0, 3)[0], numbers[-1])

    def test_seek(self):
        self.verify()
        self.choose(TELECOM, ADN)
        self.assertEqual(self.ask(simcard.SEEK, 0, 0x10, b"Ben"), (b"", "9f01"))
        self.assertEqual(self.ask(simcard.GET_RESPONSE, length=1), (b"\2", "9000"))
        self.assertEqual(self.record(0)[0], entry(*simcard.CONTACTS[1]))
        self.assertEqual(self.status(simcard.SEEK, 0, 2, b"Asha"), "9404")          # none after it
        self.assertEqual(self.status(simcard.SEEK, 0, 3, b"Asha"), "9000")          # but before it
        self.assertEqual(self.status(simcard.SEEK, 0, 1, b"\xff"), "9000")
        self.assertEqual(self.card.record, 50)

    def test_unknown(self):
        """A USIM's class, a command that there isn't, and a response that nobody left."""
        self.assertEqual(self.status(simcard.SELECT, 0, 4, length=2, kind=0), "6e00")
        self.assertEqual(self.status(0x99, length=4), "6d00")
        self.assertEqual(self.status(simcard.GET_RESPONSE, length=1), "6700")
        self.choose(GSM)
        self.assertEqual(self.status(simcard.SLEEP), "9000")
        self.assertEqual(self.status(simcard.GET_RESPONSE, length=1), "6700")       # another command came between


class Pins(CardCase):
    def tries(self):
        return self.choose(b"\x3f\0")[0][18:22].hex()

    def test_wrong_and_right(self):
        self.assertEqual((self.verify("1111"), self.tries()), ("9804", "828a838a"))
        self.assertEqual((self.verify(), self.tries()), ("9000", "838a838a"))
        self.assertTrue(self.card.pins[1].given)
        self.assertEqual(self.verify("1111"), "9804")
        self.assertFalse(self.card.pins[1].given)       # a wrong one takes it back

    def test_puk(self):
        """Three wrong PINs, and only the PUK helps; ten wrong PUKs, and nothing does."""
        self.assertEqual([self.verify("1111") for _ in range(3)], ["9804", "9804", "9840"])
        self.assertEqual((self.verify(), self.tries()), ("9840", "808a838a"))
        wrong, right = typed("11111111") + typed("4321"), typed("12345678") + typed("4321")
        self.assertEqual(self.status(simcard.UNBLOCK, 0, 0, wrong), "9804")
        self.assertEqual(self.tries(), "8089838a")
        self.assertEqual(self.status(simcard.UNBLOCK, 0, 1, right), "6b00")         # 0 is the first, not 1
        self.assertEqual((self.status(simcard.UNBLOCK, 0, 0, right), self.tries()), ("9000", "838a838a"))
        self.assertEqual((self.verify(), self.verify("4321")), ("9804", "9000"))
        self.assertEqual([self.status(simcard.UNBLOCK, 0, 0, wrong) for _ in range(10)], ["9804"] * 9 + ["9840"])
        self.assertEqual(self.status(simcard.UNBLOCK, 0, 0, right), "9840")

    def test_change(self):
        self.assertEqual(self.status(simcard.CHANGE, 0, 1, typed("1111") + typed("4321")), "9804")
        self.assertEqual(self.status(simcard.CHANGE, 0, 1, typed("1234") + typed("4321")), "9000")
        self.assertEqual((self.verify(), self.verify("4321")), ("9804", "9000"))
        self.assertEqual(self.status(simcard.CHANGE, 0, 2, typed("5678") + typed("8765")), "9000")
        self.assertEqual(self.verify("8765", 2), "9000")
        self.assertEqual((self.verify("1234", 3), self.status(simcard.VERIFY, 0, 1, b"1234")), ("6b00", "6708"))

    def test_switched_off(self):
        """The files are open without it, and the directory's status says so."""
        self.assertEqual(self.status(simcard.DISABLE, 0, 1, typed("1111")), "9804")
        self.assertEqual(self.status(simcard.DISABLE, 0, 1, typed("1234")), "9000")
        self.assertEqual((self.status(simcard.DISABLE, 0, 1, typed("1234")), self.verify()), ("9808", "9808"))
        self.card.reset()
        self.assertEqual(self.choose(GSM)[0][13], 0xb1)
        self.choose(IMSI)
        self.assertEqual(self.status(simcard.READ_BINARY, length=9), "9000")
        self.assertEqual(self.status(simcard.ENABLE, 0, 1, typed("1234")), "9000")
        self.assertEqual(self.status(simcard.ENABLE, 0, 1, typed("1234")), "9808")
        self.card.reset()
        self.choose(GSM, IMSI)
        self.assertEqual(self.status(simcard.READ_BINARY, length=9), "9804")

    def test_fixed_dialling(self):
        """The PIN2 opens its numbers, and makes the contacts invalid, which switches it on.
        Then who the subscriber is hides once after each reset, until the phone shows that it knows."""
        self.verify()
        self.choose(TELECOM, FDN)
        self.assertEqual(self.status(simcard.UPDATE_RECORD, 2, 4, entry("", "1")), "9804")
        self.choose(ADN)
        self.assertEqual(self.status(simcard.INVALIDATE), "9804")
        self.verify("5678", 2)
        self.assertEqual((self.status(simcard.INVALIDATE), self.status(simcard.INVALIDATE)), ("9000", "9810"))
        self.assertEqual((self.record(1)[1], self.choose(ADN)[0][11]), ("9810", 0))
        self.choose(FDN)
        self.assertEqual(self.status(simcard.UPDATE_RECORD, 2, 4, entry("", "1")), "9000")
        self.card.reset()
        self.verify()
        for file, length in (IMSI, 9), (LOCI, 11):
            self.assertEqual(self.choose(GSM, file)[0][11], 0)
            self.assertEqual(self.status(simcard.READ_BINARY, length=length), "9810")
            self.assertEqual(self.status(simcard.REHABILITATE), "9000")
            self.assertEqual(self.status(simcard.READ_BINARY, length=length), "9000")
        self.assertEqual(self.choose(IMSI)[0][11], 1)
        self.verify("5678", 2)
        self.choose(TELECOM, ADN)
        self.assertEqual((self.status(simcard.REHABILITATE), self.record(1)[1]), ("9000", "9000"))
        self.card.reset()
        self.assertEqual(self.choose(GSM, IMSI)[0][11], 1)


class Contents(CardCase):
    def test_nobodys(self):
        """The subscriber is in the test network 001 01, and nobody gets the numbers."""
        self.assertTrue(simcard.SUBSCRIBER.imsi.startswith("00101"))
        self.assertEqual(simcard.NETWORK, bytes.fromhex("00f110"))
        numbers = [simcard.OWN_NUMBER, simcard.CENTRE, *(number for _, number in simcard.CONTACTS),
                   *(number for number, _ in simcard.INBOX)]
        for path in "6f3b", "6f49":
            for n in range(1, self.card.files[f"3f00/7f10/{path}"].count + 1):
                file = self.card.files[f"3f00/7f10/{path}"]
                size, _, *digits = file.data[file.place(n)][simcard.NAME_SIZE:]
                if size != 0xff:
                    numbers.append(records.digits_of(bytes(digits[:size - 1])))
        self.assertEqual(len(numbers), 10)
        for number in numbers:
            self.assertRegex(number, r"^(\+15550100\d{3}|555010\d)$")

    def test_card_number(self):
        """Its last digit is the sum that it has to be (Luhn), and its country is none."""
        digits = [int(d) for d in simcard.CARD_NUMBER]
        total = sum(d if n % 2 else d * 2 - 9 * (d > 4) for n, d in enumerate(digits))
        self.assertEqual((len(digits), total % 10, simcard.CARD_NUMBER[:3]), (20, 0, "890"))

    def test_names(self):
        """In the alphabet of short messages, or with 16 bits for a character."""
        self.assertEqual(entry("Asha", "+15550100101").hex(), "41736861" + "ff" * 14 + "07915155100001f1" + "ff" * 6)
        self.assertEqual(entry("आ", "5550104")[:4], b"\x80\x09\x06\xff")
        self.assertEqual(records.CardName(simcard.NAME_SIZE).read(entry("आशा", "1")), "आशा")
        with self.assertRaises(ValueError):
            entry("a name that has no room here", "1")

    def test_messages(self):
        """Each as it came: read or not, the centre, and the packet, which records.py reads."""
        file = self.card.files["3f00/7f10/6f3c"]
        for n, (number, text) in enumerate(simcard.INBOX, 1):
            state, size, *rest = file.data[file.place(n)]
            packet, _ = records.packet_of(bytes(rest[size:]))
            self.assertEqual((state, packet.kind, str(packet.address), packet.text), ((1, 3)[n - 1], records.DELIVER, number, text))
        self.assertEqual(file.data[file.place(3)][:2], b"\0\xff")

    def test_services(self):
        """Two bits each, and a file for those that have one."""
        table = self.card.files["3f00/7f20/6f38"].data
        self.assertEqual(simcard.service_table((1, 6), 2), b"\x03\x0c")
        for service, path in {2: "7f10/6f3a", 3: "7f10/6f3b", 4: "7f10/6f3c", 7: "7f20/6f30", 9: "7f10/6f40", 10: "7f10/6f4a",
                              11: "7f10/6f4b", 12: "7f10/6f42", 13: "7f10/6f44", 17: "7f20/6f46", 18: "7f10/6f49"}.items():
            self.assertEqual(table[(service - 1) // 4] >> 2 * ((service - 1) % 4) & 3, 3)
            self.assertTrue(self.card.files[f"3f00/{path}"])

    def test_what_the_phone_asks_for(self):
        """docs/sim-commands.csv: the card has what it answered, hasn't what it said isn't
        there, and each of those has a reason."""
        with open(ROOT / "docs" / "sim-commands.csv", newline="") as f:
            rows = [row for row in csv.DictReader(f) if row["file"].startswith("3f00")]
        self.assertGreater(len(rows), 30)
        for row in rows:
            with self.subTest(row["file"]):
                self.assertEqual("9404" in row["answers"], row["file"] not in self.card.files)
                self.assertTrue(row["note"] or "9404" not in row["answers"])


class Authentication(CardCase):
    def test_both_sides(self):
        """The network gets the same answer from the same key, and another from another."""
        challenge = bytes(range(16))
        self.verify()
        self.assertEqual(self.status(simcard.RUN_ALGORITHM, data=challenge), "9804")        # not in the GSM directory
        self.choose(GSM)
        self.assertEqual(self.status(simcard.RUN_ALGORITHM, data=challenge), "9f0c")
        answer, key = simcard.SUBSCRIBER.authenticate(challenge)
        self.assertEqual(self.ask(simcard.GET_RESPONSE, length=12), (answer + key, "9000"))
        self.assertEqual((len(answer), len(key)), (4, 8))
        self.assertNotEqual(simcard.SUBSCRIBER._replace(key=bytes(16)).authenticate(challenge), (answer, key))
        self.assertNotEqual(simcard.SUBSCRIBER.authenticate(bytes(16)), (answer, key))
        with self.assertRaises(ValueError):
            simcard.SUBSCRIBER.authenticate(b"short")

    def test_behind_the_pin(self):
        self.choose(GSM)
        self.assertEqual(self.status(simcard.RUN_ALGORITHM, data=bytes(16)), "9804")


class Toolkit(CardCase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.choose(GSM)[1], "9f16")
        self.start = self.ask(simcard.TERMINAL_PROFILE, data=b"\xff" * 5)[1]

    def fetch(self, status):
        """The command that a status 91 tells of: (its number and kind, its elements)."""
        self.assertEqual(status[:2], "91")
        data, end = self.ask(simcard.FETCH, length=int(status[2:], 16))
        self.assertEqual(end, "9000")
        (tag, inner), = elements(data)
        found = elements(inner)
        self.assertEqual(tag, 0x50)
        return dict(found)[simcard.COMMAND], found

    def answer(self, command, result=0, *more):
        return self.status(simcard.TERMINAL_RESPONSE, data=element(simcard.COMMAND | 0x80, command)
                           + element(simcard.DEVICES, b"\x82\x81") + element(simcard.RESULT, bytes([result])) + b"".join(more))

    def pick(self, item):
        return self.status(simcard.ENVELOPE, data=element(0xd3, element(simcard.DEVICES, b"\1\x81"),
                                                          element(simcard.CHOSEN, bytes([item]))))

    def text(self, status):
        command, found = self.fetch(status)
        self.assertEqual(command[1], simcard.SHOW_TEXT)
        return command, dict(found)[simcard.TEXT][1:].decode()

    def test_menu(self):
        """It comes once the phone said what it can do; other commands work until it is fetched."""
        self.assertEqual(self.status(simcard.FETCH, length=1), "67" + self.start[2:])
        self.assertEqual(self.ask(simcard.STATUS, length=2)[1], self.start)
        command, found = self.fetch(self.start)
        self.assertEqual((command[1], dict(found)[simcard.NAME]), (simcard.SET_UP_MENU, b"Made-up SIM"))
        self.assertEqual({v[0]: v[1:].decode() for tag, v in found if tag == simcard.ITEM}, simcard.MENU)
        self.assertEqual(self.answer(command), "9000")
        self.assertEqual(self.status(simcard.STATUS, length=2), "9000")
        self.assertEqual(self.status(simcard.FETCH, length=1), "6700")

    def test_choices(self):
        self.answer(self.fetch(self.start)[0])
        command, text = self.text(self.pick(1))
        self.assertEqual((text, self.answer(command)), ("A made-up card for the emulator.", "9000"))
        command, _ = self.fetch(self.pick(2))
        command, text = self.text(self.answer(command, 0, element(simcard.TEXT, b"\4Asha")))
        self.assertEqual((text, self.answer(command)), ("Hello, Asha!", "9000"))
        command, _ = self.fetch(self.pick(3))
        command, text = self.text(self.answer(command, 0, element(simcard.CHOSEN, b"\3")))
        self.assertEqual((text, self.answer(command)), ("You picked Blue.", "9000"))

    def test_user_went_back(self):
        """No more comes of it, and the menu still works."""
        self.answer(self.fetch(self.start)[0])
        command, _ = self.fetch(self.pick(2))
        self.assertEqual(self.answer(command, 0x11), "9000")
        self.assertEqual(self.text(self.pick(1))[1], "A made-up card for the emulator.")

    def test_other_envelopes(self):
        """A message for the card, say, which it has no use for."""
        self.fetch(self.start)
        self.assertEqual(self.status(simcard.ENVELOPE, data=element(0xd1, element(simcard.DEVICES, b"\x83\x81"))), "6d00")

    def test_long_elements(self):
        self.assertEqual(elements(element(5, bytes(200)) + element(6, b"x")), [(5, bytes(200)), (6, b"x")])


class Kept(CardCase):
    def test_between_runs(self):
        """What the phone wrote, the PINs and a wrong try, but not that a PIN was given."""
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "cards" / "one.json"
            self.card = Card(path)
            self.card.reset()
            self.verify()
            self.assertEqual(self.status(simcard.CHANGE, 0, 1, typed("1234") + typed("4321")), "9000")
            self.choose(TELECOM, ADN)
            self.status(simcard.UPDATE_RECORD, 9, 4, entry("Made-up new", "5550109"))
            self.verify("1111")
            kept = self.card.kept()
            self.card = Card(path)
            self.card.reset()
            self.assertEqual(self.card.kept(), kept)
            self.assertEqual((self.card.pins[1].tries, self.card.pins[1].given), (2, False))
            self.assertEqual(self.verify("4321"), "9000")
            self.choose(TELECOM, ADN)
            self.assertEqual(self.record(9)[0], entry("Made-up new", "5550109"))
            self.assertEqual([p.name for p in path.parent.iterdir()], ["one.json"])
            path.write_text("{}")
            with self.assertRaisesRegex(SystemExit, "no card"):
                Card(path)

    def test_only_if_wanted(self):
        self.verify()
        self.assertIsNone(self.card.path)
        self.assertEqual(Card().kept(), Card().kept())


class Told(CardCase):
    def test_exchanges(self):
        """What log gets: the command, what it is about, also if that isn't there, and the answer."""
        told = []
        self.card.log = told.append
        self.choose(GSM, IMSI)
        self.choose(b"\x6f\x16")
        self.status(simcard.SELECT, 0, 4, length=2, kind=0)
        self.card.reset()
        *exchanges, last = told
        self.assertEqual([(e.name, e.file, e.status.hex()) for e in exchanges],
                         [("SELECT", "3f00/7f20", "9f16"), ("SELECT", "3f00/7f20/6f07", "9f0f"),
                          ("GET RESPONSE", "3f00/7f20/6f07", "9000"), ("SELECT", "3f00/7f20/6f16", "9404"),
                          ("class 00, a4", "3f00/7f20/6f07", "6e00")])
        self.assertEqual(str(exchanges[1]), "a0 a4 00 00 02 SELECT 6f07 [3f00/7f20/6f07] 9f0f")
        self.assertEqual(last, "reset")


if __name__ == "__main__":
    unittest.main()
