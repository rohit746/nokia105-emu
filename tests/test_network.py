#!/usr/bin/env python3
"""Tests of the made-up network: layer 2 (lapdm.py), its messages (gsm.py), what
it does (network.py) and its cells (cell.py), with a phone of our own that does
what a phone has to. They need no dump. tests/test_dsp.py has the DSP between a
cell and the ARM, and make cell runs it all with the firmware.

usage: .venv/bin/python -I tests/test_network.py   (make unit)
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT)]
import cell  # noqa: E402
import gsm  # noqa: E402
import lapdm  # noqa: E402
import network  # noqa: E402
import simcard  # noqa: E402
from lapdm import DISC, DM, POLL, REJ, RR, SABM, UA, UI, Frame  # noqa: E402

IMSI = simcard.SUBSCRIBER.imsi


class Frames(unittest.TestCase):
    def test_the_bytes(self):
        """Address, control, length: 3GPP TS 44.006, 6.2 to 6.6."""
        frame = Frame(0, True, UI, b"\x06\x1d")
        self.assertEqual(lapdm.pack(frame, 8).hex(), "03030906" "1d2b2b2b")
        self.assertEqual(lapdm.pack(Frame(3, False, UA | POLL)).hex(" ")[:8], "0d 73 01")
        self.assertEqual(lapdm.pack(Frame(0, True, SABM | POLL, b"ab"), from_phone=True)[:5], b"\x01\x3f\x09ab")
        self.assertEqual(lapdm.pack(Frame(0, True, 0, b"x" * 20, True))[2], 20 << 2 | 3)
        self.assertEqual(lapdm.empty().hex(), "030301" + "2b" * 20)
        with self.assertRaises(ValueError):
            lapdm.pack(Frame(0, True, UI, b"x" * 21))

    def test_there_and_back(self):
        for frame in (Frame(0, True, SABM | POLL, b"abc"), Frame(3, False, RR | 5 << 5), Frame(0, True, 0x24, b"x" * 20, True)):
            for from_phone in (False, True):
                self.assertEqual(lapdm.unpack(lapdm.pack(frame, from_phone=from_phone), from_phone), frame)

    def test_what_isnt_a_frame(self):
        for data in (b"", b"\x01\x03", b"\x00\x03\x01", b"\x81\x03\x01", b"\x01\x03\x00", b"\x01\x03\x11abc"):
            self.assertIsNone(lapdm.unpack(data), data)

    def test_the_numbers_of_a_frame(self):
        frame = Frame(0, True, 3 << 5 | POLL | 5 << 1)
        self.assertEqual((frame.is_info, frame.awaited, frame.poll, frame.sent, frame.kind), (True, 3, True, 5, 0))
        self.assertEqual([Frame(0, True, c).kind for c in (SABM | POLL, RR | 3 << 5 | POLL, REJ, DISC, UI)], [SABM, RR, REJ, DISC, UI])


class Links(unittest.TestCase):
    """The network's end of a link."""

    def setUp(self):
        self.got, self.now = [], 0
        self.link = lapdm.Link(0, lambda m: self.got.append(("message", m)), lambda m: self.got.append(("open", m)),
                               lambda: self.got.append("closed"))

    def hear(self, after=1):
        self.now += after
        return self.link.next(self.now)

    def open(self, greeting=b"hello"):
        self.link.receive(Frame(0, True, SABM | POLL, greeting))
        self.assertEqual(self.hear(), Frame(0, False, UA | POLL, greeting))     # with the same message: 8.4.1.4

    def test_the_phone_opens_it(self):
        self.open()
        self.assertEqual((self.got, self.link.state), ([("open", b"hello")], "open"))
        self.link.receive(Frame(0, True, SABM | POLL, b"hello"))        # it didn't hear the answer
        self.assertEqual(self.hear().kind, UA)
        self.assertEqual(len(self.got), 1)
        self.assertIsNone(self.hear())

    def test_messages_from_the_phone(self):
        self.open()
        self.link.receive(Frame(0, True, 0 << 1, b"a" * 20, True))
        self.assertEqual(self.hear(), Frame(0, False, RR | 1 << 5))
        self.link.receive(Frame(0, True, 1 << 1 | POLL, b"b"))
        self.assertEqual(self.hear(), Frame(0, False, RR | POLL | 2 << 5))
        self.assertEqual(self.got[1:], [("message", b"a" * 20 + b"b")])
        self.link.receive(Frame(0, True, 1 << 1, b"b"))                 # once more
        self.assertEqual(self.hear(), Frame(0, False, RR | 2 << 5))
        self.link.receive(Frame(0, True, 5 << 1, b"c"))                 # one is missing
        self.assertEqual(self.hear(), Frame(0, False, REJ | 2 << 5))
        self.assertEqual(len(self.got), 2)

    def test_messages_for_the_phone(self):
        """One block waits for its answer at a time; a long message takes several."""
        self.open()
        self.link.send(b"a" * 45)
        for n, (size, more) in enumerate(((20, True), (20, True), (5, False))):
            block = self.hear()
            self.assertEqual((block.sent, len(block.info), block.more, block.command), (n, size, more, True))
            self.assertIsNone(self.hear())
            self.link.receive(Frame(0, False, RR | (n + 1) << 5))
        self.assertTrue(self.link.idle)

    def test_a_block_that_nobody_answers(self):
        self.open()
        self.link.send(b"x")
        first = self.hear()
        self.assertFalse(first.poll)
        self.assertIsNone(self.hear(lapdm.T200 - 1))
        self.assertEqual(self.hear(1), first._replace(control=first.control | POLL))
        for _ in range(lapdm.N200[20] - 1):
            self.assertIsNotNone(self.hear(lapdm.T200))
        self.assertIsNone(self.hear(lapdm.T200))
        self.assertEqual((self.got[-1], self.link.state), ("closed", "closed"))

    def test_the_answer_goes_with_a_block(self):
        self.open()
        self.link.send(b"x")
        self.link.receive(Frame(0, True, 0, b"y"))
        self.assertEqual(self.hear().kind, RR)
        self.assertEqual(self.hear().awaited, 1)

    def test_the_network_opens_it(self):
        self.link.send(b"news")
        self.assertEqual(self.hear(), Frame(0, True, SABM | POLL))
        self.link.receive(Frame(0, False, UA | POLL))
        self.assertEqual(self.hear(), Frame(0, True, 0, b"news"))

    def test_the_phone_doesnt_open_it(self):
        self.link.send(b"news")
        self.hear()
        self.link.receive(Frame(0, False, DM | POLL))
        self.assertEqual((self.got, self.hear()), (["closed"], None))

    def test_the_end(self):
        self.open()
        self.link.receive(Frame(0, True, DISC | POLL))
        self.assertEqual(self.hear(), Frame(0, False, UA | POLL))
        self.assertEqual(self.got[-1], "closed")
        self.link.receive(Frame(0, True, DISC | POLL))
        self.assertEqual(self.hear(), Frame(0, False, DM | POLL))
        self.link.receive(Frame(0, True, 0 | POLL, b"late"))
        self.assertEqual(self.hear(), Frame(0, False, DM | POLL))
        self.assertEqual(len(self.got), 2)

    def test_the_network_ends_it(self):
        self.open()
        self.link.close()
        self.assertEqual(self.hear(), Frame(0, True, DISC | POLL))
        self.link.receive(Frame(0, False, UA | POLL))
        self.assertEqual(self.got[-1], "closed")

    def test_without_a_link(self):
        self.link.receive(Frame(0, True, UI, b"report"))
        self.link.receive(Frame(0, True, UI))
        self.assertEqual((self.got, self.hear()), ([("message", b"report")], None))


class Messages(unittest.TestCase):
    """The bytes of layer 3, by hand from 3GPP TS 44.018 and 24.008."""

    def test_an_area(self):
        self.assertEqual(gsm.Area("001", "01", 0x0101).pack().hex(), "00f1100101")
        self.assertEqual(gsm.Area("310", "150", 0xfffe).pack().hex(), "130051fffe")
        self.assertEqual(gsm.Area("001", "01", 1).plmn(), simcard.NETWORK)

    def test_identities(self):
        for identity, packed in ((gsm.Identity(gsm.IMSI, "001010000000001"), "0910100000000010"),
                                 (gsm.Identity(gsm.IMSI, "00101000000001"), "01101000000000f1"),
                                 (gsm.Identity(gsm.TMSI, "01020304"), "f401020304")):
            self.assertEqual(identity.pack().hex(), packed)
            self.assertEqual(gsm.identity_of(identity.pack()), identity)
        for nobody in (b"", gsm.NOBODY, b"\xf4\1"):
            self.assertIsNone(gsm.identity_of(nobody))

    def test_a_list_of_channels(self):
        self.assertEqual(gsm.channel_list([1, 20, 124]).hex(), "08" + "00" * 12 + "080001")
        for channel in (0, 125):
            with self.assertRaises(ValueError):
                gsm.channel_list([channel])

    def test_system_information(self):
        access, selection, area = gsm.Access(2, 7), gsm.Selection(2, 5, 0), gsm.Area("001", "01", 0x0101)
        self.assertEqual(gsm.info_1([20], access).hex(), "550619" + "00" * 13 + "080000" + "9d0000" + "2b")
        self.assertEqual(gsm.info_2([20], 2, access).hex(), "59061a" + "00" * 13 + "080000" + "02" + "9d0000")
        self.assertEqual(gsm.info_3(1, area, gsm.control_channel(2, 1, 0), selection, access).hex(),
                         "49061b" + "0001" + "00f1100101" + "490000" + "25" + "4500" + "9d0000" + "2b" * 4)
        self.assertEqual(gsm.info_4(area, selection, access).hex(), "31061c" + "00f1100101" + "4500" + "9d0000" + "2b" * 10)
        self.assertEqual(len(gsm.info_5([20])), 18)
        self.assertEqual(gsm.info_6(1, area, 2).hex(), "061e" + "0001" + "00f1100101" + "25" + "02")

    def test_the_common_channel(self):
        self.assertEqual(gsm.paging().hex(), "1506210001f0" + "2b" * 17)
        one, two = gsm.Identity(gsm.TMSI, "01020304"), gsm.Identity(gsm.IMSI, IMSI)
        self.assertEqual(gsm.paging(one).hex(), "2506210005f401020304" + "2b" * 13)
        self.assertEqual(gsm.paging(one, two).hex(), "4d06210005f401020304" + "17080910100000000010" + "2b" * 3)
        with self.assertRaises(ValueError):
            gsm.paging(one, one, one)
        channel = gsm.Dedicated(gsm.SDCCH_4 + 1, 0, 1, 20)
        frame = 5 * 1326 + 1002                                 # T1 5, T2 14, T3 33
        self.assertEqual(gsm.immediate_assignment(channel, 0x1d, frame, 3).hex(), "2d063f00" "282014" "1d2c2e" "0300" + "2b" * 11)
        self.assertEqual(gsm.immediate_reject(0x1d, frame, 9).hex(), "4d063a00" + "1d2c2e09" * 4 + "2b" * 3)

    def test_for_one_phone(self):
        self.assertEqual(gsm.cipher_command(1).hex(), "063501")
        self.assertEqual(gsm.cipher_command(3).hex(), "063505")
        area = gsm.Area("001", "01", 0x0101)
        self.assertEqual(gsm.update_accept(area).hex(), "050200f1100101")
        self.assertEqual(gsm.update_accept(area, gsm.Identity(gsm.TMSI, "01020304")).hex(), "050200f1100101" "1705f401020304")
        # 11 letters of 7 bits are 77, so 3 of the 80 are over; "hello" as 3GPP TS 23.038 packs it
        self.assertEqual(gsm.information("hello", "Made-up Net").hex(), "0532" "4306" "85" "e8329bfd06" "450b83cd30b9dcaac341ce321d")

    def test_what_a_phone_asks_for(self):
        """Messages that the firmware sent in the runs of tools/cell_runs.py."""
        def request(text):
            return gsm.request_of(bytes.fromhex(text))
        imsi, tmsi = gsm.Identity(gsm.IMSI, IMSI), gsm.Identity(gsm.TMSI, "dea32dba")
        self.assertEqual(request("05087000f110fffe33080910100000000010"), gsm.Request("location", imsi, 7, bytes.fromhex("00f110fffe")))
        self.assertEqual(request("05081200f11001013305f4dea32dba"), gsm.Request("attach", tmsi, 1, bytes.fromhex("00f1100101")))
        self.assertEqual(request("0524180333598205f4dea32dba"), gsm.Request("service", tmsi, 1, service=8))
        self.assertEqual(request("0627010333598205f4dea32dba"), gsm.Request("page", tmsi, 1))
        self.assertEqual(request("05013305f4dea32dba"), gsm.Request("detach", tmsi))
        for other in ("", "05", "0508", "050870", "052418", "051b", "05087000f110fffe33", "05087000f110fffe3301f0"):
            self.assertIsNone(request(other), other)

    def test_a_numbered_message(self):
        """Every second one of a phone has bit 7 set: 3GPP TS 24.007 11.2.3.2."""
        self.assertEqual(gsm.kind_of(b"\x05\x5b"), (gsm.MOBILITY, gsm.IDENTITY_COMPLETE))
        self.assertEqual(gsm.name_of(b"\x05\x54"), "AUTHENTICATION RESPONSE")
        self.assertEqual((gsm.name_of(b"\x03\x7f"), gsm.name_of(b"\x05")), ("message 3f of the protocol 3", "a message that is too short"))

    def test_a_measurement_report(self):
        """Of the firmware too: 44.018 10.5.2.20."""
        report = gsm.report_of(bytes.fromhex("0615323200630940" + "00" * 10))
        self.assertEqual(report, gsm.Report(50, 0, True, ((35, 1, 0o12),)))
        nothing = gsm.report_of(bytes.fromhex("0615327201c0" + "00" * 12))
        self.assertEqual((nothing.valid, nothing.neighbours), (False, ()))
        self.assertIsNone(gsm.report_of(b"\x06\x15"))


class Phone:
    """What a phone does, by itself and in the least words: it listens to a
    cell, frame by frame, asks for a channel and answers on it."""

    def __init__(self, its, who=simcard.SUBSCRIBER, tick=0):
        self.cell, self.who, self.tick = its, who, tick
        self.number, self.said = None, []       # its SDCCH; what the network said there
        self.cipher = None
        self.heard = []                         # on the common channel
        self.sequence, self.key, self.identity = 7, None, gsm.Identity(gsm.IMSI, who.imsi)
        self.talks = True

    def run(self, frames):
        for _ in range(frames):
            frame = self.cell.frame(self.tick)
            if frame % 51 in cell.COMMON:
                self.common(self.cell.downlink(frame)[0])
            if self.number is not None:
                self.dedicated(frame)
            self.tick += 1

    def common(self, block):
        self.heard.append(block)

    def ask(self, first, asked=0x1d):
        """Get a channel, and begin with a message."""
        while self.cell.frame(self.tick) % 51 not in cell.ACCESS:
            self.tick += 1
        frame = self.cell.frame(self.tick)
        self.heard = []
        self.cell.access(frame, asked, self.cell.colours)
        self.run(60)
        found = [block for block in self.heard if block[2] == gsm.IMMEDIATE_ASSIGNMENT and block[7:10] == gsm.request_reference(asked, frame)]
        if not found:
            return False
        self.number = found[0][4] >> 3 & 3
        self.sent = self.expected = 0
        self.out, self.pieces = [Frame(0, True, SABM | POLL, first)], b""
        return True

    def dedicated(self, frame):
        if frame % 51 in cell.UP and cell.UP[frame % 51] == self.number and self.talks:
            block = self.out.pop(0) if self.out else Frame(0, True, UI)
            self.cell.uplink(frame, lapdm.pack(block, from_phone=True), self.cipher)
        if frame % 51 in cell.DOWN and cell.DOWN[frame % 51] == self.number:
            data, cipher = self.cell.downlink(frame)
            block = lapdm.unpack(data, from_phone=False) if cipher == self.cipher else None
            if block and block.is_info:
                if block.sent == self.expected:
                    self.expected = self.expected + 1 & 7
                    self.pieces += block.info
                    self.out.append(Frame(0, False, RR | self.expected << 5))
                    if not block.more:
                        message, self.pieces = self.pieces, b""
                        self.said.append(message)
                        self.answer(message)

    def send(self, message):
        self.out.append(Frame(0, True, self.sent << 1 | self.expected << 5, message))
        self.sent = self.sent + 1 & 7

    def answer(self, message):
        kind = gsm.kind_of(message)
        if kind == (gsm.MOBILITY, gsm.AUTHENTICATION_REQUEST):
            answer, self.key = self.who.authenticate(message[3:19])
            self.sequence = message[2]
            self.send(b"\x05\x14" + answer)
        elif kind == (gsm.RADIO, gsm.CIPHER_COMMAND):
            self.cipher = (message[2] >> 1) + 1, self.key
            self.out.clear()
            self.send(b"\x06\x32")
        elif kind == (gsm.MOBILITY, gsm.UPDATE_ACCEPT):
            self.identity = gsm.identity_of(message[9:])
            self.send(b"\x05\x1b")
        elif kind == (gsm.MOBILITY, gsm.IDENTITY_REQUEST):
            packed = gsm.Identity(gsm.IMSI, self.who.imsi).pack()
            self.send(b"\x05\x19" + bytes([len(packed)]) + packed)
        elif kind == (gsm.RADIO, gsm.CHANNEL_RELEASE):
            self.out.append(Frame(0, True, DISC | POLL))

    def packed(self):
        packed = self.identity.pack()
        return bytes([len(packed)]) + packed

    def update(self):
        return self.ask(bytes([5, 8, self.sequence << 4]) + b"\x00\xf1\x10\xff\xfe\x33" + self.packed())

    def leave(self):
        self.number, self.cipher = None, None

    def names(self):
        return [gsm.name_of(message) for message in self.said]


class Networks(unittest.TestCase):
    def setUp(self):
        self.net = network.Network()
        self.cell = cell.Cell(self.net, 20, 0o11, 1, neighbours=[20, 33], begins=1000)
        self.phone = Phone(self.cell)
        self.log = []
        self.net.log = self.log.append

    def member(self):
        return self.net.members[IMSI]

    def registered(self):
        self.assertTrue(self.phone.update())
        self.phone.run(51 * 20)
        self.phone.leave()
        self.phone.said.clear()

    def test_a_phone_registers(self):
        self.assertTrue(self.phone.update())
        self.phone.run(51 * 20)
        self.assertEqual(self.phone.names(), ["AUTHENTICATION REQUEST", "CIPHERING MODE COMMAND", "LOCATION UPDATING ACCEPT",
                                              "MM INFORMATION", "CHANNEL RELEASE"])
        member = self.member()
        self.assertEqual((member.registered, member.tmsi, member.key, member.sequence, member.cell),
                         (True, self.phone.identity.value, self.phone.key, 1, self.cell))
        self.assertEqual(self.phone.said[2][2:7], self.net.area.pack())
        self.assertIn(gsm.network_name("Made-up Net"), self.phone.said[3])
        self.phone.leave()
        self.phone.run(200)
        self.assertEqual(self.cell.channels, [None] * 4)
        self.assertIn(f"{IMSI} by the cell 20", self.net.summary())
        self.assertTrue(self.log[0].startswith("phone    CHANNEL REQUEST  1d"))

    def test_with_the_same_key_it_isnt_asked_again(self):
        self.registered()
        self.assertTrue(self.phone.update())
        self.phone.run(51 * 20)
        self.assertEqual(self.phone.names()[0], "CIPHERING MODE COMMAND")
        self.assertTrue(self.member().registered)

    def test_another_key(self):
        self.phone.who = simcard.Subscriber(IMSI, b"another key")
        self.phone.update()
        self.phone.run(51 * 12)
        self.assertEqual(self.phone.names(), ["AUTHENTICATION REQUEST", "AUTHENTICATION REJECT", "CHANNEL RELEASE"])
        self.assertEqual((self.member().registered, self.member().key), (False, None))

    def test_an_unknown_card(self):
        self.phone = Phone(self.cell, simcard.Subscriber("001010000000002", b""))
        self.phone.update()
        self.phone.run(51 * 12)
        self.assertEqual(self.phone.said[0], bytes([5, gsm.UPDATE_REJECT, 2]))
        self.assertEqual(self.phone.names()[1:], ["CHANNEL RELEASE"])

    def test_an_unknown_tmsi(self):
        self.phone.identity = gsm.Identity(gsm.TMSI, "ffff0000")
        self.phone.update()
        self.phone.run(51 * 20)
        self.assertEqual(self.phone.names()[0], "IDENTITY REQUEST")
        self.assertTrue(self.member().registered)

    def test_without_a_cipher(self):
        self.net.algorithm = 0
        self.phone.update()
        self.phone.run(51 * 20)
        self.assertNotIn("CIPHERING MODE COMMAND", self.phone.names())
        self.assertTrue(self.member().registered)

    def test_a_phone_says_goodbye(self):
        self.registered()
        self.assertTrue(self.phone.ask(b"\x05\x01\x33" + self.phone.packed()))
        self.phone.run(51 * 5)
        self.assertEqual((self.member().registered, self.phone.names()), (False, ["CHANNEL RELEASE"]))
        self.assertFalse(self.net.page(IMSI))

    def test_a_phone_that_falls_silent(self):
        """It is let go, and its channel is free again."""
        self.phone.update()
        self.phone.run(51 * 2)
        self.phone.talks = False
        self.phone.run(network.PATIENCE + 51 * 3)
        self.assertIsNone(self.phone.cell.channels[0].connection.work)
        self.phone.run(cell.NOT_LEFT + 51)
        self.assertEqual(self.cell.channels, [None] * 4)

    def test_nobody_takes_the_channel(self):
        self.cell.access(1000 - 1000 % 51 + 51 + 20, 0x1d, 0o11)
        self.assertIsNotNone(self.cell.channels[0])
        self.phone.tick = 200
        self.phone.run(cell.NOT_TAKEN + 51)
        self.assertEqual(self.cell.channels, [None] * 4)

    def test_a_first_message_that_makes_no_sense(self):
        self.phone.ask(b"\x03\x05")
        self.phone.run(51 * 5)
        self.assertEqual(self.phone.said, [gsm.channel_release(0x5f)])

    def test_a_phone_is_called(self):
        self.registered()
        answered = []
        self.assertTrue(self.net.page(IMSI, lambda connection: (answered.append(connection.member), connection.release())))
        self.phone.heard.clear()
        self.phone.run(51 * 4)
        place, calls = cell.paging_place(IMSI), [block for block in self.phone.heard if self.phone.identity.pack() in block]
        self.assertEqual((place, len(calls), calls[0]), ((0, 2), 2, gsm.paging(self.phone.identity)))
        self.phone.ask(b"\x06\x27\0\x03\x33\x59\x82" + self.phone.packed(), asked=0x88)
        self.phone.run(51 * 12)
        self.assertEqual(answered, [self.member()])
        self.assertEqual((self.cell.called, dict(self.net.called)), ({}, {}))

    def test_a_phone_that_doesnt_answer(self):
        self.registered()
        self.net.page(IMSI)
        self.phone.heard.clear()
        self.phone.run(51 * 40)
        self.assertEqual(sum(self.phone.identity.pack() in block for block in self.phone.heard), cell.PAGES)
        self.assertEqual((self.cell.called, dict(self.net.called)), ({}, {}))

    def service(self, kind=4):
        return b"\x05\x24" + bytes([self.member().sequence << 4 | kind]) + b"\x03\x33\x59\x82" + self.phone.packed()

    def test_a_service_that_nobody_takes(self):
        self.registered()
        self.phone.ask(self.service())
        self.phone.run(51 * 5)
        self.assertEqual(self.phone.said, [gsm.service_reject(32), gsm.channel_release()])

    def test_a_service_that_somebody_takes(self):
        """Where short messages and calls plug in."""
        self.registered()
        came, ended = [], []

        def handler(connection, message):
            came.append(message)
            connection.ended.append(lambda: ended.append(True))
            connection.send(b"\x89\x04")
        self.net.services[gsm.SHORT_MESSAGES] = handler
        self.phone.ask(self.service())
        self.phone.run(51 * 6)
        self.assertEqual(self.phone.names(), ["CIPHERING MODE COMMAND"])
        self.phone.send(b"\x09\x01hello")
        self.phone.run(51 * 5)
        self.assertEqual((came, self.phone.said[-1]), ([b"\x09\x01hello"], b"\x89\x04"))
        self.cell.channels[0].connection.release()
        self.phone.run(51 * 6)
        self.assertEqual(ended, [True])


class Cells(unittest.TestCase):
    """What is in which frame: 3GPP TS 45.002, clause 7."""

    def setUp(self):
        self.net = network.Network()
        self.cell = cell.Cell(self.net, 20, 0o11, 1)

    def test_the_synchronisation_bursts(self):
        self.assertEqual([n for n in range(51) if self.cell.sync(n)], [1, 11, 21, 31, 41])
        frame = 1234 * 1326 + 26 * 17 + 5
        frame += (21 - frame) % 51
        t1, t2, t3 = frame // 1326, frame % 26, 2
        bits = int.from_bytes(cell.sync_burst(0o11, frame)[:3], "big") << 1 | cell.sync_burst(0o11, frame)[3]
        self.assertEqual((bits >> 19, bits >> 8 & 0x7ff, bits >> 3 & 31, bits & 7), (0o11, t1, t2, t3))

    def test_the_system_information(self):
        """45.002 6.3.1.3: which one comes with each of eight multiframes."""
        kinds = [self.cell.downlink(51 * n + cell.BROADCAST)[0][2] for n in range(8)]
        self.assertEqual([kinds[n] for n in (0, 1, 2, 3, 6, 7)], [gsm.SI1, gsm.SI2, gsm.SI3, gsm.SI4, gsm.SI3, gsm.SI4])

    def test_every_block(self):
        """The four channels don't meet each other or anything else, both ways."""
        ends = [cell.BROADCAST, *cell.COMMON, *cell.DOWN, *(n % 51 for n in cell.SLOW_DOWN)]
        frames = [end - n for end in {*ends} for n in range(4)] + [n - k for n in cell.SYNC for k in (0, 1)]
        self.assertEqual((len(frames), len({*frames})), (50, 50))
        up = [(end - n) % 102 for end in (*cell.UP, *(u + 51 for u in cell.UP), *cell.SLOW_UP) for n in range(4)]
        up += [n + k for n in cell.ACCESS for k in (0, 51)]
        self.assertEqual(sorted(up), list(range(102)))
        self.assertEqual({cell.SLOW_DOWN[n + 51 * k] for n in (45, 49) for k in (0, 1)}, {0, 1, 2, 3})
        self.assertIsNone(self.cell.downlink(2))
        self.assertIsNone(self.cell.downlink(cell.BROADCAST, slot=1))

    def test_an_access_burst(self):
        self.cell.access(20, 0x1d, 0o12)            # another cell's
        self.cell.access(7, 0x1d, 0o11)             # not where one may come
        self.cell.access(20, 0x1d, 0o11, slot=2)
        self.assertEqual((self.cell.channels, len(self.cell.common)), ([None] * 4, 0))
        for n in range(5):
            self.cell.access(20 + n, 0x10 + n, 0o11)
        self.assertEqual([block[2] for block in self.cell.common], [gsm.IMMEDIATE_ASSIGNMENT] * 4 + [gsm.IMMEDIATE_REJECT])
        self.assertEqual([block[4] >> 3 for block in self.cell.common][:4], [4, 5, 6, 7])
        self.assertEqual(self.cell.downlink(51 + 9)[0], gsm.immediate_assignment(gsm.Dedicated(4, 0, 1, 20), 0x10, 20))

    def test_the_slow_channel(self):
        self.cell.access(20, 0x1d, 0o11)
        blocks = [self.cell.downlink(102 * n + 45)[0] for n in (1, 2)]
        self.assertEqual(blocks[0][:2], bytes([cell.FULL_POWER, cell.ADVANCE]))
        kinds = {lapdm.unpack(block[2:], from_phone=False).info[1] for block in blocks}
        self.assertEqual(kinds, {gsm.SI5, gsm.SI6})
        report = bytes.fromhex("0615323200630940" + "00" * 10)
        self.cell.uplink(102 * 2 + 60, b"\5\0" + lapdm.pack(Frame(0, True, UI, report), 21, from_phone=True))
        self.assertEqual(self.cell.channels[0].report.level, 50)

    def test_a_block_with_another_key_is_noise(self):
        self.cell.access(20, 0x1d, 0o11)
        channel, mine, other = self.cell.channels[0], (1, b"k" * 8), (1, b"x" * 8)
        hello = lapdm.pack(Frame(0, True, SABM | POLL, b"\x03\x05"), from_phone=True)
        self.cell.uplink(51 + 40, hello, other)
        self.assertEqual(channel.links[0].state, "closed")
        self.cell.uplink(51 + 40, hello)
        self.assertEqual(channel.links[0].state, "open")
        channel.cipher(*mine)
        self.assertIsNone(self.cell.downlink(102 + 25)[1])      # until the phone has turned it on
        empty = lapdm.pack(Frame(0, True, UI), from_phone=True)
        self.cell.uplink(102 + 40, empty, mine)
        self.assertEqual(self.cell.downlink(153 + 25)[1], mine)

    def test_the_numbers_begin_again(self):
        """What lasts for a while doesn't notice it."""
        self.cell.begins = self.cell.now = cell.HYPERFRAME - 40
        self.assertEqual([self.cell.frame(n) for n in (39, 40, 41)], [cell.HYPERFRAME - 1, 0, 1])
        self.cell.access(next(n for n in range(cell.HYPERFRAME - 40, cell.HYPERFRAME) if n % 51 == 20), 0x1d, 0o11)
        self.cell.downlink(25)
        self.assertIsNotNone(self.cell.channels[0])
        self.cell.downlink(cell.NOT_TAKEN + 40)
        self.assertIsNone(self.cell.channels[0])

    def test_two_cells(self):
        net = cell.made_up(-70)
        self.assertEqual([(its.channel, its.level) for its in net.cells], [(20, 40 << 4), (33, 25 << 4)])
        self.assertEqual(cell.made_up(-110).cells[1].level, 0)
        for level in (-111, -46):
            with self.assertRaises(ValueError):
                cell.made_up(level)
        self.assertNotEqual(net.cells[0].frame(0) % 51, net.cells[1].frame(0) % 51)

    def test_the_phone_is_switched_on_again(self):
        self.cell.access(20, 0x1d, 0o11)
        self.cell.downlink(1000 * 51 + 5)
        ended = []
        self.cell.access(1001 * 51 + 20, 0x1d, 0o11)
        self.cell.channels[0].connection.ended.append(lambda: ended.append(True))
        self.net.phone_is_on_again()
        self.assertEqual((self.cell.channels, self.cell.frame(0), ended), ([None] * 4, 1001 * 51 + 20, [True]))


if __name__ == "__main__":
    unittest.main()
