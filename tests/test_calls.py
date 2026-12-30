#!/usr/bin/env python3
"""Tests of calls: the codec and the sounds at both ends (speech.py, fullrate.c),
the messages and the network's part of a call (callcontrol.py), and the traffic
channel (cell.py), with a phone of our own. They need no dump. tests/test_dsp.py
has the DSP between the channel and the ARM, and make calls runs it all with the
firmware.

usage: .venv/bin/python -I tests/test_calls.py   (make unit)
"""
import hashlib
import random
import sys
import tempfile
import unittest
import wave
from array import array
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import callcontrol  # noqa: E402
import cell  # noqa: E402
import gsm  # noqa: E402
import lapdm  # noqa: E402
import network  # noqa: E402
import speech  # noqa: E402
from lapdm import DISC, POLL, RR, SABM, UA, UI, Frame  # noqa: E402
from test_network import IMSI, Phone  # noqa: E402


def pieces(voice, count):
    return [voice.next() for _ in range(count)]


class Codec(unittest.TestCase):
    """The full rate codec: 3GPP TS 06.10. That it is right to the bit was checked with that
    specification's own sequences, which aren't ours to keep here (docs/NETWORK.md)."""

    def through(self, voice, count=50):
        coder, decoder = speech.Coder(), speech.Decoder()
        return [sample for piece in pieces(voice, count) for sample in decoder.samples(coder.frame(piece))]

    def test_a_tone_comes_out_as_it_went_in(self):
        for hertz in (300, 440, 1000, 2000):
            pure, peak = speech.strength(self.through(speech.Tone(hertz))[1600:], hertz)
            self.assertGreater(pure, 0.98, hertz)
            self.assertAlmostEqual(peak, speech.TONE_PEAK, delta=0.1 * speech.TONE_PEAK)

    def test_every_bit(self):
        """What these made-up sounds become, as the version that passed the sequences had it."""
        rng, coder, decoder = random.Random(60), speech.Coder(), speech.Decoder()
        digest = hashlib.sha256()
        for n in range(100):
            loud = (0, 40, 3000, 32767)[n // 5 % 4]
            frame = coder.frame(array("h", (rng.randint(-loud, loud) for _ in range(speech.SAMPLES))))
            digest.update(frame + decoder.samples(frame).tobytes())
        self.assertEqual(digest.hexdigest(), "1d818ee91595bd139c693afb7b73659b161f5a6933c622e6c3dbbbe96588b551")

    def test_silence(self):
        frame = speech.Coder().frame(speech.SILENCE)
        self.assertEqual((len(frame), frame[0] >> 4), (speech.BYTES, 0xd))
        self.assertLess(max(map(abs, self.through(speech.Voice()))), 50)

    def test_a_frame_that_is_lost(self):
        """The last one is said again, more quietly each time (3GPP TS 06.11, 6)."""
        coder, decoder = speech.Coder(), speech.Decoder()
        self.assertEqual(set(decoder.samples(None)), {0})
        for piece in pieces(speech.Tone(500), 10):
            before = decoder.samples(coder.frame(piece))
        peaks = [max(map(abs, before)), *(max(map(abs, decoder.samples(None))) for _ in range(20))]
        self.assertGreater(peaks[1], peaks[0] / 4)
        self.assertGreater(peaks[1], peaks[3])
        self.assertEqual(peaks[-1], 0)

    def test_frames_that_make_no_sense(self):
        decoder, rng = speech.Decoder(), random.Random(1)
        for _ in range(200):
            self.assertEqual(len(decoder.samples(rng.randbytes(speech.BYTES))), speech.SAMPLES)


class Sounds(unittest.TestCase):
    def file(self, samples, rate=8000, channels=1, width=2):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "a.wav"
        with wave.open(str(path), "wb") as file:
            file.setnchannels(channels)
            file.setsampwidth(width)
            file.setframerate(rate)
            file.writeframes(array("h" if width == 2 else "b", samples).tobytes())
        return path

    def test_a_file(self):
        voice = speech.voice(str(self.file(range(1, 201))))
        self.assertEqual([list(piece[:41]) for piece in pieces(voice, 3)], [list(range(1, 42)), [*range(161, 201), 0], [0] * 41])
        voice.again()
        self.assertEqual(voice.next()[0], 1)

    def test_a_file_of_another_rate(self):
        for rate, channels in ((44100, 2), (16000, 1), (6000, 1)):
            tone = speech.Tone(1000 * speech.RATE / rate)       # which is 1000 Hz at this rate
            samples = [sample for piece in pieces(tone, rate // 160) for sample in piece for _ in range(channels)]
            voice = speech.voice(str(self.file(samples, rate, channels)))
            self.assertAlmostEqual(len(voice.all), 8000, delta=200)
            pure, peak = speech.strength(voice.all, 1000)
            self.assertGreater(pure, 0.95, rate)
            self.assertGreater(peak, 0.8 * speech.TONE_PEAK, rate)

    def test_what_is_no_sound(self):
        for text in (str(self.file([1, 2], width=1)), "0hz", "4000hz"):
            with self.assertRaises(ValueError):
                speech.voice(text)
        with self.assertRaises(OSError):
            speech.voice("nothing.wav")

    def test_a_recording(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "heard.wav"
            recording = speech.Recording(path)
            recording.close()
            self.assertFalse(path.exists())             # nobody heard anything
            recording.add([1, -2, 3])
            recording.close()
            self.assertEqual(list(speech.voice(str(path)).next()[:4]), [1, -2, 3, 0])

    def test_how_much_is_a_tone(self):
        both = [a + b for a, b in zip(speech.Tone(440).next(), speech.Tone(1000).next())] * 5
        self.assertEqual(speech.strength([0] * 100, 440), (0.0, 0.0))
        self.assertAlmostEqual(speech.strength(speech.Tone(1000).next(), 1000)[0], 1, delta=0.001)
        self.assertLess(speech.strength(speech.Tone(1100).next(), 1000)[0], 0.3)
        self.assertLess(speech.strength(both, 1000)[0], 0.6)


class Messages(unittest.TestCase):
    """24.008, 9.3 and 10.5.4."""

    def test_numbers(self):
        for number, data in (("+15550100199", "915155100091f9"), ("5550123", "81550521f3"), ("*100#", "811a00fb")):
            self.assertEqual((callcontrol.number_bytes(number).hex(), callcontrol.number_of(bytes.fromhex(data))), (data, number))
        self.assertEqual(callcontrol.number_of(bytes.fromhex("11815510")), "+5501")
        self.assertEqual(callcontrol.number_of(b""), "")

    def test_elements(self):
        found = callcontrol.elements(bytes.fromhex("04066004020005" "81" "a1" "5e0481550521" "2c35" "15"))
        self.assertEqual(found, {4: bytes.fromhex("600402000581"), 0xa1: b"", 0x5e: bytes.fromhex("81550521"), 0x2c: b"5", 0x15: b""})

    def test_causes(self):
        self.assertEqual(callcontrol.cause(16), b"\x02\xe4\x90")

    def test_an_assignment(self):
        """44.018 9.1.2, 10.5.2.5a and 10.5.2.6: a full rate channel in slot 2, with speech of the version 1."""
        message = gsm.assignment_command(gsm.Dedicated(gsm.TRAFFIC, 2, 1, 20), 5)
        self.assertEqual((message.hex(), gsm.name_of(message)), ("062e0a2014056301", "ASSIGNMENT COMMAND"))


class Caller(Phone):
    """test_network's phone, which also goes to a traffic channel and speaks there."""

    def __init__(self, its):
        super().__init__(its)
        self.slot, self.goes = None, True
        self.speech = []
        self.says = speech.Coder().frame(speech.SILENCE)

    def dedicated(self, frame):
        if self.slot is None:
            super().dedicated(frame)
        elif frame % 26 in cell.SPEECH:
            block = self.out.pop(0) if self.out else None
            self.cell.uplink(frame, lapdm.pack(block, from_phone=True) if block else self.says, self.cipher, self.slot)
            data, cipher = self.cell.downlink(frame, self.slot) or (None, None)
            if data and len(data) == gsm.BLOCK:
                self.link(lapdm.unpack(data, from_phone=False))
            elif data:
                self.speech.append(data)
        elif frame % 104 == cell.slow_ends(self.slot):
            self.cell.downlink(frame, self.slot)
            self.cell.uplink(frame, b"\5\0" + lapdm.pack(Frame(0, True, UI), 21, from_phone=True), self.cipher, self.slot)

    def link(self, block):
        if block.is_info and block.sent == self.expected:
            self.expected = self.expected + 1 & 7
            self.out.append(Frame(0, False, RR | self.expected << 5))
            self.said.append(block.info)
            self.answer(block.info)

    def answer(self, message):
        super().answer(message)
        kind = gsm.kind_of(message)
        if kind == (gsm.RADIO, gsm.ASSIGNMENT_COMMAND):
            if self.goes:
                self.slot = message[2] & 7
                self.sent = self.expected = 0
                self.out = [Frame(0, True, SABM | POLL)]
                self.send(b"\x06\x29\0")
            else:
                self.send(b"\x06\x2f\0")
        elif kind == (gsm.CALLS, callcontrol.SETUP):
            self.say(callcontrol.CONFIRMED)
        elif kind == (gsm.CALLS, callcontrol.CONNECT):
            self.say(callcontrol.CONNECT_ACKNOWLEDGE)
        elif kind == (gsm.CALLS, callcontrol.DISCONNECT):
            self.say(callcontrol.RELEASE)
        elif kind == (gsm.CALLS, callcontrol.RELEASE):
            self.say(callcontrol.RELEASE_COMPLETE)

    def say(self, kind, rest=b""):
        """A message about the call. This side's number of it is 0 when it called, and 8 when it was called."""
        self.send(bytes([self.transaction << 4 | gsm.CALLS, kind]) + rest)

    def leave(self):
        super().leave()
        self.slot = None


class Calls(unittest.TestCase):
    SETUP = bytes.fromhex("0406600402000581" "5e0581550521f3")

    def setUp(self):
        self.net = network.Network()
        self.heard = []
        self.calls = callcontrol.Calls(self.net, speech.Tone(1000), self.heard.extend, picks_up=1)
        self.cell = cell.Cell(self.net, 20, 0o11, 1, neighbours=[20, 33], begins=1000)
        self.phone = Caller(self.cell)
        self.phone.update()
        self.phone.run(51 * 20)
        self.phone.leave()
        self.phone.said.clear()

    def service(self, kind=1):
        member = self.net.members[IMSI]
        return b"\x05\x24" + bytes([member.sequence << 4 | kind]) + b"\x03\x33\x59\x82" + self.phone.packed()

    def dial(self):
        self.phone.transaction = 0
        self.phone.ask(self.service())
        self.phone.run(51 * 4)
        self.phone.say(callcontrol.SETUP, self.SETUP)
        self.phone.run(51 * 7)

    def is_called(self):
        self.phone.transaction = 8
        self.assertIsNone(self.calls.ring("5550199"))
        self.phone.run(51 * 4)
        self.phone.ask(b"\x06\x27" + bytes([self.net.members[IMSI].sequence]) + b"\x03\x33\x59\x82" + self.phone.packed(), asked=0x88)
        self.phone.run(51 * 20)

    def nothing_is_left(self):
        self.phone.run(51 * 12)
        self.assertEqual((self.cell.channels, self.cell.traffic, self.calls.calls), ([None] * 4, {}, {}))

    def test_the_phone_calls(self):
        self.dial()
        self.assertEqual(self.phone.names(), ["CIPHERING MODE COMMAND", "CALL PROCEEDING", "ASSIGNMENT COMMAND", "ALERTING"])
        call = self.calls.log[0]
        self.assertEqual((call.number, call.state, self.phone.said[-1]), ("5550123", "alerting", b"\x83\x01"))
        self.assertEqual((self.cell.channels, list(self.cell.traffic), self.phone.speech), ([None] * 4, [1], []))   # nobody speaks yet
        self.phone.says = speech.Coder().frame(speech.Tone(440).next())
        self.phone.run(26 * 60)
        self.assertEqual((self.phone.said[-1], call.state), (b"\x83\x07", "active"))
        decoder = speech.Decoder()
        samples = [sample for frame in self.phone.speech for sample in decoder.samples(frame)]
        self.assertGreater(speech.strength(samples[800:8800], 1000)[0], 0.98)
        self.assertGreater(max(self.heard), 1000)
        self.phone.say(callcontrol.DISCONNECT, b"\x02\xe0\x90")
        self.phone.run(51 * 6)
        self.assertEqual((self.phone.names()[-2:], self.phone.said[-2]), (["RELEASE", "CHANNEL RELEASE"], b"\x83\x2d\x08\x02\xe4\x90"))
        self.nothing_is_left()

    def test_it_is_called(self):
        self.is_called()
        self.assertEqual(self.phone.names(), ["CIPHERING MODE COMMAND", "SETUP", "ASSIGNMENT COMMAND"])
        self.assertEqual(self.phone.said[1], bytes.fromhex("0305" "0401a0" "5c0581550591f9"))
        self.phone.say(callcontrol.ALERTING)
        self.phone.say(callcontrol.CONNECT)
        self.phone.run(26 * 20)
        self.assertEqual((self.phone.said[-1], self.calls.log[0].state), (b"\x03\x0f", "active"))
        self.assertGreater(len(self.phone.speech), 50)
        self.calls.hang_up()
        self.phone.run(51 * 6)
        self.assertEqual((self.phone.names()[-3:], self.phone.said[-3]),
                         (["DISCONNECT", "RELEASE COMPLETE", "CHANNEL RELEASE"], b"\x03\x25\x02\xe4\x90"))
        self.nothing_is_left()

    def test_nobody_answers_the_phone(self):
        self.is_called()
        self.phone.say(callcontrol.ALERTING)
        self.phone.run(round(callcontrol.RINGS * network.FRAMES) + 51 * 6)
        self.assertEqual(self.phone.said[-3], b"\x03\x25\x02\xe4\x93")
        self.nothing_is_left()

    def test_nobody_answers_there(self):
        self.calls.picks_up = None
        self.dial()
        self.phone.run(26 * 200)
        self.assertEqual(self.calls.log[0].state, "alerting")

    def test_a_phone_that_isnt_there(self):
        self.net.members[IMSI].registered = False
        self.assertEqual(self.calls.ring(), "isn't registered")

    def test_a_phone_that_is_in_a_call(self):
        self.dial()
        self.assertEqual((self.calls.ring(), len(self.calls.log)), ("is in a call", 1))

    def test_all_channels_are_taken(self):
        self.cell.traffic = {slot: self.cell_that_stays() for slot in cell.SLOTS}
        self.dial()
        self.phone.run(51 * 6)
        self.assertEqual(self.phone.names()[1:], ["CALL PROCEEDING", "DISCONNECT", "RELEASE COMPLETE", "CHANNEL RELEASE"])
        self.assertEqual(self.phone.said[2], b"\x83\x25\x02\xe4\xa2")

    @staticmethod
    def cell_that_stays():
        class Taken:
            def over(self):
                return False
        return Taken()

    def test_a_phone_that_doesnt_get_to_the_channel(self):
        """44.018 3.4.3.3: it says so on the old one, and the new one is free again."""
        self.phone.goes = False
        self.dial()
        self.phone.run(51 * 6)
        self.assertEqual(self.phone.names()[-3:], ["DISCONNECT", "RELEASE COMPLETE", "CHANNEL RELEASE"])
        self.phone.run(cell.NOT_TAKEN)
        self.nothing_is_left()

    def test_keys_and_what_isnt_there(self):
        self.dial()
        self.phone.run(26 * 20)
        self.phone.said.clear()
        self.phone.say(callcontrol.START_TONE, b"\x2c5")
        self.phone.say(callcontrol.STOP_TONE)
        self.phone.say(callcontrol.HOLD)
        self.phone.say(callcontrol.STATUS_ENQUIRY)
        self.phone.run(26 * 10)
        self.assertEqual(self.phone.said, [b"\x83\x36\x2c5", b"\x83\x32", b"\x83\x1a\x02\xe4\xcf", b"\x83\x3d\x02\xe4\x9e\xca"])
        self.assertEqual(self.calls.log[0].keys, "5")

    def test_another_service_meanwhile(self):
        """One that nobody takes is refused, and the call goes on."""
        self.dial()
        self.phone.send(self.service(8))
        self.phone.run(26 * 20)
        self.assertIn(gsm.service_reject(32), self.phone.said)
        self.assertEqual(self.calls.log[0].state, "active")

    def test_a_service_that_outlasts_the_call(self):
        self.net.services[gsm.SHORT_MESSAGES] = lambda connection, message: None
        self.dial()
        self.phone.send(self.service(4))
        self.phone.run(26 * 20)
        self.assertIn(gsm.service_accept(), self.phone.said)
        connection = self.cell.traffic[1].connection
        self.phone.say(callcontrol.DISCONNECT, b"\x02\xe0\x90")
        self.phone.run(51 * 6)
        self.assertEqual((self.calls.calls, connection.releasing, self.phone.names()[-1]), ({}, False, "RELEASE"))
        connection.done()
        self.phone.run(26 * 4)
        self.assertEqual(self.phone.names()[-1], "CHANNEL RELEASE")

    def test_a_message_about_no_call(self):
        self.dial()
        self.phone.said.clear()
        self.phone.send(b"\x13" + bytes([callcontrol.SETUP]) + self.SETUP)          # a second one
        self.phone.run(26 * 4)
        self.assertEqual(self.phone.said[0], b"\x93\x2a\x08\x02\xe4\xd1")

    def test_an_emergency_call(self):
        self.phone.transaction = 0
        self.phone.ask(self.service(2))
        self.phone.run(51 * 4)
        self.phone.say(callcontrol.EMERGENCY_SETUP, self.SETUP[:8])
        self.phone.run(51 * 20)
        self.assertEqual((self.calls.log[0].number, self.calls.log[0].state), ("112", "active"))

    def test_the_phone_is_gone(self):
        """Switched off in a call: everything of it ends."""
        self.dial()
        self.phone.run(26 * 20)
        self.net.phone_is_on_again()
        self.assertEqual((self.calls.calls, self.cell.traffic, self.calls.log[0].state), ({}, {}, "over"))


class Traffic(unittest.TestCase):
    """45.002, clause 7, table 1."""

    def setUp(self):
        self.net = network.Network()
        self.cell = cell.Cell(self.net, 20, 0o11, 1, neighbours=[20, 33])
        self.cell.access(20, 0x1d, 0o11)
        self.before = self.cell.channels[0]
        self.before.used = self.before.expected = 1, b"k" * 8
        self.before.taken = True
        self.cell.downlink(1039)

    def test_which_block_is_where(self):
        self.assertEqual([cell.slow_ends(slot) for slot in (0, 1, 2, 7)], [90, 103, 12, 77])
        self.before.traffic()
        self.before.connection.speech = self
        said = [n for n in range(104) if self.cell.downlink(1040 + n, slot=1)]
        self.assertEqual(said, sorted([26 * k + n for k in range(4) for n in cell.SPEECH] + [103]))
        self.assertIsNone(self.cell.downlink(1040 + 104 + 3, slot=2))

    def down(self):
        return b"speech"

    def test_the_cipher_goes_on_and_the_old_channel_ends(self):
        there = self.before.traffic()
        self.assertEqual(there, gsm.Dedicated(1, 1, 1, 20))
        hello = lapdm.pack(Frame(0, True, SABM | POLL), from_phone=True)
        self.cell.uplink(1040 + 3, hello, None, 1)              # without the cipher it is noise
        self.assertIs(self.cell.channels[0], self.before)
        self.cell.uplink(1040 + 7, hello, self.before.used, 1)
        self.assertEqual((self.cell.channels[0], self.before.connection.channel), (None, self.cell.traffic[1]))
        data, cipher = self.cell.downlink(1040 + 11, slot=1)
        self.assertEqual((lapdm.unpack(data, from_phone=False).kind, cipher), (UA, self.before.used))
        self.cell.uplink(1040 + 16, lapdm.pack(Frame(0, True, DISC | POLL), from_phone=True), self.before.used, 1)
        self.cell.downlink(1040 + 16 + cell.AFTERWARDS, slot=1)
        self.assertEqual(self.cell.traffic, {})

    def test_nobody_comes(self):
        """The new channel is free again, and the connection goes on over the old one."""
        self.before.traffic()
        self.cell.downlink(1040 + cell.NOT_TAKEN)
        self.assertEqual((self.cell.traffic, self.cell.channels[0], self.before.connection.releasing), ({}, self.before, False))

    def test_short_messages_beside_speech(self):
        """They go on the slow channel, in blocks of 18 bytes: 24.011 2.2."""
        self.before.traffic()
        channel = self.cell.traffic[1]
        channel.send(b"m" * 30, lapdm.SHORT_MESSAGES)
        self.assertIsNone(channel.down())
        blocks = []
        for answer in (UA | POLL, RR | 1 << 5, RR | 2 << 5):
            data = self.cell.downlink(1040 + 104 * len(blocks) + 103, slot=1)[0]
            blocks.append(lapdm.unpack(data[2:], from_phone=False))
            self.cell.uplink(1040 + 104 * len(blocks) + 103 - 104, b"\5\0" + lapdm.pack(Frame(3, False, answer), 21, from_phone=True),
                             self.before.used, 1)
        self.assertEqual([(block.sapi, len(block.info)) for block in blocks], [(3, 0), (3, 18), (3, 12)])
        self.assertEqual(lapdm.unpack(self.cell.downlink(1040 + 104 * 3 + 103, slot=1)[0][2:], from_phone=False).sapi, 0)


if __name__ == "__main__":
    unittest.main()
