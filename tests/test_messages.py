#!/usr/bin/env python3
"""Tests of the short messages (sms.py) and the supplementary services (ussd.py)
of the made-up network, and of what network.py and cell.py do for them, without a
firmware. They need no dump; make sms runs it all with the firmware.

usage: .venv/bin/python -I tests/test_messages.py   (make unit)
"""
import argparse
import datetime
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT)]
import cell  # noqa: E402
import gsm  # noqa: E402
import lapdm  # noqa: E402
import network  # noqa: E402
import options  # noqa: E402
import records  # noqa: E402
import simcard  # noqa: E402
import sms  # noqa: E402
import ussd  # noqa: E402

IMSI = simcard.SUBSCRIBER.imsi
SMMA = bytes([sms.MEMORY_FREE, 5])
LONG = "A made-up text that goes in parts. " * 10


class Channel:
    """What a connection has below it, with the phone's end in the hands of a test."""
    cell = None
    now = 0

    def __init__(self, net):
        self.out, self.released, self.connection = [], False, net.connect(self)

    def send(self, message, sapi):
        self.out.append((sapi, message))

    def release(self):
        self.released = True

    def said(self):
        """What came since the last time."""
        out, self.out = self.out, []
        return [message for _, message in out]


class Case(unittest.TestCase):
    def setUp(self):
        self.net = network.Network()
        self.net.cells.append(self)         # as a cell: it notes who is called
        self.calls = 0
        self.member = self.net.members[IMSI]
        self.member.registered, self.member.tmsi = True, "01020304"

    def page(self, imsi, identity):
        self.calls += 1

    def page_ends(self, imsi):
        pass

    def connected(self, protocol=None):
        """A phone on a channel, that has asked for a service or answered a call."""
        channel = Channel(self.net)
        connection = channel.connection
        connection.member, connection.secured = self.member, True
        if protocol:
            self.ask(channel, protocol)
            self.assertEqual(channel.said(), [gsm.service_accept()])
        else:
            self.net.answered(connection)
        return channel

    def ask(self, channel, protocol):
        service = next(n for n, p in network.SERVICE_OF.items() if p == protocol)
        channel.connection.received(bytes([5, 0x24, service, 3, 0x33, 0x59, 0x82, 5, 0xf4, 1, 2, 3, 4]))

    def over(self, channel):
        self.assertTrue(channel.released)
        channel.connection.over()


class Bytes(unittest.TestCase):
    def test_who_it_is_from(self):
        """23.040 9.1.2.5: a number, or letters."""
        self.assertEqual(sms.address("+15550100101"), ("15550100101", 0x91))
        self.assertEqual(sms.address("5550105"), ("5550105", 0x81))
        self.assertEqual(sms.address("*100#"), ("*100#", 0x81))
        self.assertEqual(records.address_bytes(sms.address("Made-up")).hex(), "0dd0cd30b9dcaac301")
        self.assertEqual([sms.number_of(sms.address(n)) for n in ("+15550100101", "5550105", "Made-up")],
                         ["+15550100101", "5550105", "Made-up"])
        for wrong in ("", "Twelve chars", "1" * 21, "आशा"):
            with self.assertRaises(ValueError):
                sms.address(wrong)

    def test_the_time(self):
        self.assertEqual(sms.stamp(datetime.datetime(2026, 12, 30, 9, 5, 47)).hex(), "62210390507400")

    def test_a_message_for_a_phone(self):
        """24.011 7.3.1.1 and 23.040 9.2.2.1, byte by byte."""
        packet, = sms.incoming("Hi", "5550105", datetime.datetime(2026, 1, 2, 12), 1)
        self.assertEqual(sms.relay_data(7, "+15550100199", packet).hex(),
                         "01" "07" "07915155100091f9" "00" "13" "04" "0781550501f5" "00" "00" "62102021000000" "02" "c834")

    def test_the_parts_say_that_more_comes(self):
        parts = sms.incoming(LONG, "5550105", sms.BEGINNING, 9)
        self.assertEqual([p.first for p in parts], [0x40, 0x40, 0x44])
        self.assertEqual([p.part for p in parts], [(9, 3, n) for n in (1, 2, 3)])
        self.assertEqual(records.whole([records.packet_of(records.packet_bytes(p))[0] for p in parts])[0][0], LONG)

    def test_what_a_phone_relays(self):
        self.assertEqual(sms.relayed(bytes.fromhex("0003" "00" "03915155" "02" "abcd")), (sms.DATA_UP, 3, b"\xab\xcd"))
        self.assertEqual(sms.relayed(bytes.fromhex("0204" "41020000")), (sms.ACK_UP, 4, None))
        self.assertEqual(sms.relayed(bytes.fromhex("0409" "0116" "41020000")), (sms.ERROR_UP, 9, 22))
        for cut in ("", "00", "000300039151", "000300039151550a00"):
            with self.assertRaises(ValueError):
                sms.relayed(bytes.fromhex(cut))

    def test_the_option(self):
        self.assertEqual(options.short_message("2000:+15550100101:At 10:30"), (2000, "+15550100101", "At 10:30"))
        for wrong in ("2000", "2000:5550105", "soon:5550105:x", "1:a name that is too long:x"):
            with self.assertRaises(argparse.ArgumentTypeError):
                options.short_message(wrong)


class Messages(Case):
    def setUp(self):
        super().setUp()
        self.centre = sms.Centre(self.net)
        self.states = []
        self.centre.changed = lambda message: self.states.append((message.number, message.state))

    def takes(self, channel, cause=0):
        """The phone gets one message, acknowledges it on both layers, and gives its Packet."""
        said = [message for message in channel.said() if message[1] == sms.CP_DATA]
        message, = said
        head = message[0]
        self.assertFalse(head & sms.OTHER_SIDE)
        channel.connection.received(bytes([head | 0x80, sms.CP_ACK]), 3)
        answer = bytes([sms.ERROR_UP, message[4], 1, cause]) if cause else bytes([sms.ACK_UP, message[4], 0x41, 2, 0, 0])
        at = 5 + message[5] + 1
        channel.connection.received(bytes([head | 0x80, sms.CP_DATA, len(answer)]) + answer, 3)
        self.assertEqual(channel.out[0], (lapdm.SHORT_MESSAGES, bytes([head, sms.CP_ACK])))
        return records.packet_of(message[at + 2:])[0]

    def submits(self, channel, packet, head=0x09, reference=1):
        """The phone sends one, up to the network's answer, which it doesn't acknowledge yet."""
        data = records.packet_bytes(packet)
        relayed = bytes([sms.DATA_UP, reference, 0, 2, 0x91, 0x51, len(data)]) + data
        channel.connection.received(bytes([head, sms.CP_DATA, len(relayed)]) + relayed, 3)
        acknowledged, answer = channel.said()
        self.assertEqual(acknowledged, bytes([head | 0x80, sms.CP_ACK]))
        self.assertEqual(answer[:2], bytes([head | 0x80, sms.CP_DATA]))
        return answer[3:]

    def packet(self, text="Hi", number="5550107", report=False, **fields):
        return records.split(text, 1, address=sms.address(number), first=0x11 | sms.REPORT_WANTED * report, **fields)

    def test_the_phone_is_called_and_gets_it(self):
        message = self.centre.send("5550105", "Hi")
        self.assertEqual((self.calls, message.state), (1, sms.WAITS))
        channel = self.connected()
        packet = self.takes(channel)
        self.assertEqual((packet.kind, packet.text, sms.number_of(packet.address)), (records.DELIVER, "Hi", "5550105"))
        self.assertEqual((message.state, str(message)), (sms.DELIVERED, "network  from 5550105, delivered: 'Hi'"))
        self.over(channel)
        self.assertEqual((self.calls, self.states), (1, [("5550105", "waits"), ("5550105", "delivered")]))

    def test_all_parts_on_one_connection(self):
        """24.011 5.4. It has it when it has all of them."""
        message = self.centre.send("5550105", LONG)
        channel = self.connected()
        packets = []
        for state in (sms.WAITS, sms.WAITS, sms.DELIVERED):
            packets.append(self.takes(channel))
            self.assertEqual(message.state, state)
        self.assertEqual(records.whole(packets)[0][0], LONG)
        self.over(channel)

    def test_each_long_message_has_a_reference_of_its_own(self):
        for _ in range(2):
            self.centre.send("5550105", LONG)
        self.assertEqual({packet.part[0] for packet, _ in self.centre.waiting[IMSI]}, {1, 2})

    def test_it_waits_for_a_phone_that_is_off(self):
        self.member.registered = False
        self.centre.send("5550105", "Hi")
        self.assertEqual(self.calls, 0)
        self.member.registered = True
        for function in self.net.arrived:           # what network.register() does
            function(IMSI)
        self.assertEqual(self.calls, 1)
        self.net.unanswered(IMSI)                   # and it is called again
        self.assertEqual(self.calls, 2)
        self.assertEqual(self.takes(self.connected()).text, "Hi")

    def test_what_was_cut_off_comes_again(self):
        self.centre.send("5550105", "Hi")
        channel = self.connected()
        channel.connection.over()
        self.assertEqual(self.calls, 2)
        self.assertEqual(self.takes(self.connected()).text, "Hi")

    def test_a_phone_that_refuses(self):
        message = self.centre.send("5550105", LONG)
        channel = self.connected()
        self.takes(channel, cause=sms.INVALID)
        self.takes(channel)
        self.takes(channel)
        self.assertEqual(message.state, "refused (96)")
        self.over(channel)

    def test_a_phone_without_room(self):
        """It gets the message when it says that it has room: 24.011 6.3.3."""
        message = self.centre.send("5550105", "Hi")
        channel = self.connected()
        self.takes(channel, cause=sms.MEMORY_FULL)
        self.over(channel)
        self.centre.send("5550105", "More")
        self.assertEqual((message.state, self.calls), (sms.WAITS, 1))
        channel = self.connected(gsm.SHORT_MESSAGES)
        channel.connection.received(bytes([0x09, sms.CP_DATA, 2]) + SMMA, 3)
        self.assertEqual(channel.said()[1][3:], bytes([sms.ACK_DOWN, 5]))
        channel.connection.received(bytes([0x09, sms.CP_ACK]), 3)
        self.assertEqual([self.takes(channel).text for _ in range(2)], ["Hi", "More"])
        self.over(channel)

    def test_the_phone_sends_one(self):
        channel = self.connected(gsm.SHORT_MESSAGES)
        self.assertEqual(self.submits(channel, *self.packet()), bytes([sms.ACK_DOWN, 1]))
        self.assertFalse(channel.released)
        channel.connection.received(bytes([0x09, sms.CP_ACK]), 3)
        self.assertEqual(channel.said(), [gsm.channel_release()])
        self.over(channel)
        self.assertEqual([str(m) for m in self.centre.messages], ["phone    to 5550107, delivered: 'Hi'"])

    def test_the_phone_sends_parts(self):
        """It asks again before it ends the last transaction (24.011 5.4), and nothing of the network's comes in between."""
        parts = self.packet(LONG, report=True)
        parts[:-1] = [part._replace(first=part.first & ~sms.REPORT_WANTED) for part in parts[:-1]]
        channel = self.connected(gsm.SHORT_MESSAGES)
        self.centre.send("5550105", "Meanwhile")
        self.assertEqual(channel.said(), [])
        for n, part in enumerate(parts):
            self.submits(channel, part, n << 4 | 9, n)
            if part is not parts[-1]:
                self.ask(channel, gsm.SHORT_MESSAGES)
                self.assertEqual(channel.said(), [gsm.service_accept()])
                channel.connection.received(bytes([n << 4 | 9, sms.CP_ACK]), 3)
                self.assertEqual(channel.said(), [])
        channel.connection.received(bytes([0x29, sms.CP_ACK]), 3)
        self.assertEqual((self.takes(channel).text, self.takes(channel).kind), ("Meanwhile", records.REPORT))
        self.over(channel)
        self.assertEqual([m.text for m in self.centre.messages if m.from_phone], [LONG])

    def test_a_report(self):
        """23.040 9.2.2.3: which message it is about, by its number and to whom, and when."""
        for number, status in (("5550107", 0), (sms.NOBODY, 0x41)):
            channel = self.connected(gsm.SHORT_MESSAGES)
            self.submits(channel, self.packet(number=number, report=True)[0]._replace(reference=77))
            channel.connection.received(bytes([0x09, sms.CP_ACK]), 3)
            report = self.takes(channel)
            self.assertEqual((report.kind, report.reference, sms.number_of(report.address), report.status),
                             (records.REPORT, 77, number, status))
            self.assertEqual(report.times, (sms.stamp(sms.BEGINNING),) * 2)
            self.over(channel)
        self.assertEqual([m.state for m in self.centre.messages], ["delivered", "refused (1)"])

    def test_to_its_own_number(self):
        """It comes back, and the report comes when it has."""
        channel = self.connected(gsm.SHORT_MESSAGES)
        self.submits(channel, *self.packet(number=simcard.OWN_NUMBER, report=True))
        channel.connection.received(bytes([0x09, sms.CP_ACK]), 3)
        came, report = self.takes(channel), self.takes(channel)
        self.assertEqual((came.kind, came.text, sms.number_of(came.address)), (records.DELIVER, "Hi", simcard.OWN_NUMBER))
        self.assertEqual((report.kind, report.status), (records.REPORT, 0))
        self.over(channel)

    def test_what_isnt_a_message(self):
        channel = self.connected(gsm.SHORT_MESSAGES)
        for n, (relayed, cause) in enumerate(((bytes([sms.DATA_UP, 3, 0, 0, 2, 0x01, 0x05]), sms.INVALID),
                                              (bytes([sms.DATA_UP, 3, 0, 0, 24, 0x02, 1]) + bytes(22), sms.NOT_IMPLEMENTED),
                                              (bytes([7, 3]), sms.INVALID))):
            channel.connection.received(bytes([n << 4 | 9, sms.CP_DATA, len(relayed)]) + relayed, 3)
            self.assertEqual(channel.said()[1][3:], bytes([sms.ERROR_DOWN, 3, 1, cause]))
        channel.connection.received(b"\x39\x01", 3)
        self.assertEqual(channel.said()[1][3:], bytes([sms.ERROR_DOWN, 0, 1, sms.INVALID]))
        self.assertEqual(self.centre.messages, [])


class Services(Case):
    def setUp(self):
        super().setUp()
        self.services = ussd.Services(self.net)
        self.channel = self.connected(gsm.SERVICES)

    def dial(self, text, number=2, operation=ussd.PROCESS_REQUEST):
        part = ussd.invoke(number, operation, ussd.text_argument(text))
        self.channel.connection.received(bytes([0x0b, 0x40 | ussd.REGISTER, ussd.FACILITY_ELEMENT, len(part)]) + part + b"\x7f\x01\0")

    def answer(self, number, text):
        part = ussd.result(number, ussd.REQUEST, ussd.text_argument(text))
        self.channel.connection.received(bytes([0x0b, ussd.FACILITY, len(part)]) + part)

    def test_lengths(self):
        data = ussd.element(0x30, b"x" * 200)
        self.assertEqual(data[:3], b"\x30\x81\xc8")
        self.assertEqual(ussd.elements(data + b"\x02\x01\x05"), [(0x30, b"x" * 200), (2, b"\x05")])
        for cut in (b"\x30", b"\x30\x05abc", b"\x30\x82\x01"):
            with self.assertRaises(ValueError):
                ussd.elements(cut)

    def test_texts(self):
        """23.038 6.1.2.3.1: seven bits that are left at the end are a CR, or they would read as an @."""
        self.assertEqual(ussd.text_bytes("*100#"), (0x0f, bytes.fromhex("aa180c3602")))
        self.assertEqual(ussd.text_bytes("1234567")[1].hex(), "31d98c56b3dd1a")
        self.assertEqual(ussd.text_bytes("आ"), (0x48, b"\x09\x06"))
        for text in ("*100#", "1234567", "12345678", "नमस्ते", "a" * 182):
            self.assertEqual(ussd.text_of(*ussd.text_bytes(text)), text)
        for text in ("a" * 183, "आ" * 81):
            with self.assertRaises(ValueError):
                ussd.text_bytes(text)

    def test_the_question_after_registering(self):
        """What the firmware asks: is calling somebody else instead (0x21) on? It isn't provisioned."""
        self.channel.connection.received(bytes.fromhex("0b7b1c0da10b02010102010e30030401217f0100"))
        self.assertEqual([m.hex() for m in self.channel.said()], ["8b2a1c0da20b020101300602010e800100", "060d00"])
        self.over(self.channel)
        self.services.status[0x21] = 7
        self.channel = self.connected(gsm.SERVICES)
        self.channel.connection.received(bytes.fromhex("0b7b1c0da10b02010102010e30030401217f0100"))
        self.assertEqual(self.channel.said()[0][-1], 7)

    def test_a_code(self):
        self.dial("*100#")
        said, end = self.channel.said()
        self.assertEqual(said, bytes.fromhex("8b2a1c25a223020102301e02013b301904010f0414") + ussd.text_bytes(ussd.BALANCE)[1])
        self.assertEqual(end, gsm.channel_release())

    def test_a_question_back(self):
        """24.090 6.1: in the same transaction, and the last answer is that to the phone's own question."""
        self.dial("*101#", number=5)
        for n, (answer, start) in enumerate((("9", "There is"), ("1", None)), 1):
            question, = self.channel.said()
            self.assertEqual((question[:2], question[2]), (bytes([0x8b, ussd.FACILITY]), len(question) - 3))
            (tag, inside), = ussd.elements(question[3:])
            self.assertEqual((tag, inside[:6]), (ussd.INVOKE, bytes([2, 1, n, 2, 1, ussd.REQUEST])))
            self.answer(n, answer)
        last, _ = self.channel.said()
        self.assertEqual(last[4:], ussd.result(5, ussd.PROCESS_REQUEST, ussd.text_argument(ussd.BALANCE)))
        self.assertEqual(self.services.dialogues, {})

    def test_the_user_leaves(self):
        self.dial("*101#")
        self.channel.said()
        self.channel.connection.received(b"\x0b\x2a")
        self.assertEqual((self.channel.said(), self.services.dialogues), ([gsm.channel_release()], {}))

    def test_the_phone_cant_answer(self):
        self.dial("*101#")
        self.channel.said()
        part = ussd.error(1, 72)
        self.channel.connection.received(bytes([0x0b, ussd.FACILITY, len(part)]) + part)
        self.assertEqual(self.channel.said(), [b"\x8b\x2a", gsm.channel_release()])

    def test_what_the_network_doesnt_do(self):
        for ask, answer in ((lambda: self.dial("*199#"), ussd.error(2, 36)),
                            (lambda: self.dial("x", operation=ussd.ACTIVATE_SS), ussd.error(2, 21)),
                            (lambda: self.dial("x", operation=99), ussd.reject(2, 1)),
                            (lambda: self.channel.connection.received(b"\x0b\x3b"), None),
                            (lambda: self.channel.connection.received(b"\x0b\x3b\x1c\x04\xa1\x09\x02\x01"), None)):
            ask()
            said, end = self.channel.said()
            self.assertEqual(said, b"\x8b\x2a" + (bytes([ussd.FACILITY_ELEMENT, len(answer)]) + answer if answer else b""))
            self.assertEqual(end, gsm.channel_release())
            self.over(self.channel)
            self.channel = self.connected(gsm.SERVICES)

    def test_a_message_during_a_question(self):
        """They go on side by side, and the connection ends with the last of them."""
        centre = sms.Centre(self.net)
        self.dial("*101#")
        self.channel.said()
        centre.send("5550105", "Hi")
        self.assertEqual((self.calls, self.channel.out[0][0], self.channel.connection.uses), (0, lapdm.SHORT_MESSAGES, 2))
        self.channel.said()
        self.channel.connection.received(b"\x89\x01\x02\x02\x01", 3)
        self.assertFalse(self.channel.released)
        self.answer(1, "1")
        self.assertTrue(self.channel.released)


class OnTheAir(unittest.TestCase):
    def test_the_link_of_messages(self):
        """24.011 2.2: on the SDCCH itself, and before the release."""
        net = network.Network()
        its = cell.Cell(net, 20, 0o11, 1)
        its.access(20, 0x1d, 0o11)
        channel = its.channels[0]
        channel.came(lapdm.pack(lapdm.Frame(0, True, lapdm.SABM | lapdm.POLL, b"\x05\x24"), from_phone=True), None)
        while channel.links[0].next(its.clock):
            pass
        channel.links[0]._start()
        channel.send(b"\x89\x04", lapdm.SHORT_MESSAGES)
        channel.send(gsm.channel_release())
        first = lapdm.unpack(channel.down(), from_phone=False)
        self.assertEqual((first.sapi, first.kind), (lapdm.SHORT_MESSAGES, lapdm.SABM))
        channel.came(lapdm.pack(lapdm.Frame(3, False, lapdm.UA | lapdm.POLL), from_phone=True), None)
        blocks = [lapdm.unpack(channel.down(), from_phone=False) for _ in range(2)]
        self.assertEqual([(b.sapi, b.info) for b in blocks], [(3, b"\x89\x04"), (0, gsm.channel_release())])
        slow = lapdm.unpack(channel.slow_down()[2:], from_phone=False)
        self.assertEqual((slow.sapi, slow.kind), (0, lapdm.UI))


if __name__ == "__main__":
    unittest.main()
