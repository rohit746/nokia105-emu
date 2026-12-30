"""Calls over the made-up network, as the network handles them: 3GPP TS 24.008,
clause 5. A section named here is one of it. The other party is made up too:
it has a number, a voice (speech.py), and picks up and hangs up as it is told.

  Calls      takes what phones say about calls, network.services[gsm.CALLS], and has the other party
             ring(number)       it calls the phone
             hang_up()          it ends the call
  Call       one call, from the first message to the last

A call goes over a full rate traffic channel, which the phone gets as soon as
it said what it wants (5.2.1.9, 5.2.2.7), and with speech in the full
rate codec, which every phone has. A phone has one call at a time.
"""
import gsm
import speech

# types of messages: 10.4, table 10.3
ALERTING, PROCEEDING, SETUP, CONNECT, CONFIRMED, EMERGENCY_SETUP, CONNECT_ACKNOWLEDGE = 0x01, 0x02, 0x05, 0x07, 0x08, 0x0e, 0x0f
HOLD, HOLD_REJECT, RETRIEVE, RETRIEVE_REJECT = 0x18, 0x1a, 0x1c, 0x1e
REFUSED = {HOLD: HOLD_REJECT, RETRIEVE: RETRIEVE_REJECT}
DISCONNECT, RELEASE_COMPLETE, RELEASE = 0x25, 0x2a, 0x2d
STOP_TONE, STOP_TONE_ACKNOWLEDGE, STATUS_ENQUIRY, START_TONE, START_TONE_ACKNOWLEDGE, NOTIFY, STATUS, FACILITY = \
    0x31, 0x32, 0x34, 0x35, 0x36, 0x3e, 0x3d, 0x3a

gsm.NAMES.update(((gsm.CALLS, kind), name) for kind, name in {
    ALERTING: "ALERTING", PROCEEDING: "CALL PROCEEDING", SETUP: "SETUP", CONNECT: "CONNECT", CONFIRMED: "CALL CONFIRMED",
    EMERGENCY_SETUP: "EMERGENCY SETUP", CONNECT_ACKNOWLEDGE: "CONNECT ACKNOWLEDGE", DISCONNECT: "DISCONNECT",
    RELEASE_COMPLETE: "RELEASE COMPLETE", RELEASE: "RELEASE", STOP_TONE: "STOP DTMF", STOP_TONE_ACKNOWLEDGE: "STOP DTMF ACKNOWLEDGE",
    START_TONE: "START DTMF", START_TONE_ACKNOWLEDGE: "START DTMF ACKNOWLEDGE", STATUS_ENQUIRY: "STATUS ENQUIRY", STATUS: "STATUS",
    HOLD: "HOLD", HOLD_REJECT: "HOLD REJECT", RETRIEVE: "RETRIEVE", RETRIEVE_REJECT: "RETRIEVE REJECT", NOTIFY: "NOTIFY", FACILITY: "FACILITY"}.items())

# elements: 10.5.4
BEARER, CAUSE, CALLING, CALLED, KEYPAD = 0x04, 0x08, 0x5c, 0x5e, 0x2c
SPEECH_BEARER = bytes([BEARER, 1, 0xa0])        # 10.5.4.5: speech, over full rate
NORMAL, NO_ANSWER, NO_CHANNEL, ENQUIRED, NOT_IMPLEMENTED, WRONG_TRANSACTION = 16, 19, 34, 30, 79, 81      # causes: 10.5.4.11
INTERNATIONAL, UNKNOWN_KIND = 0x91, 0x81        # 10.5.4.7: the kind of a number and its plan
STATES = {"new": 6, "proceeding": 3, "alerting": 4, "active": 10, "ending": 12}         # as the network counts them: 10.5.4.6
DIGITS = "0123456789*#abc"                      # table 10.5.118

NUMBER = "+15550100199"                         # the other party, made up
PICKS_UP, RINGS = 3, 30                         # seconds until it picks up, and until it gives up


def elements(data):
    """What is behind the type of a message: {element: its bytes} (24.007 11.2)."""
    found, at = {}, 0
    while at < len(data):
        if data[at] & 0x80:                     # one byte, the value in it
            found.setdefault(data[at], b"")
            at += 1
        elif data[at] == KEYPAD:                # and one byte behind it: 10.5.4.17
            found.setdefault(KEYPAD, bytes(data[at + 1:at + 2]))
            at += 2
        else:
            size = data[at + 1] if at + 1 < len(data) else 0
            found.setdefault(data[at], bytes(data[at + 2:at + 2 + size]))
            at += 2 + size
    return found


def cause(value):
    """With its length: coded as here, from a network that serves the other party."""
    return bytes([2, 0xe4, 0x80 | value])


def cause_of(data):
    """The number in a cause's bytes, or None."""
    at = 1 if data and data[0] & 0x80 else 2
    return data[at] & 0x7f if len(data) > at else None


def number_bytes(number):
    """10.5.4.9: a number's kind and digits, without tag and length."""
    kind = INTERNATIONAL if number.startswith("+") else UNKNOWN_KIND
    codes = "".join(f"{DIGITS.index(digit):x}" for digit in number.lstrip("+"))
    return bytes([kind]) + gsm.digits_bytes(codes)


def number_of(data):
    """The number in those bytes; a phone may leave out who may see it, the second one."""
    if not data:
        return ""
    digits = data[1 if data[0] & 0x80 else 2:]
    codes = [half for byte in digits for half in (byte & 15, byte >> 4) if half != 15]
    return "+" * (data[0] >> 4 & 7 == 1) + "".join(DIGITS[code] for code in codes)


class Call:
    """One call over a connection. transaction is the first half-byte of the
    network's messages: a number and whether the phone began it (24.007 11.2.3.1.3)."""

    def __init__(self, calls, connection, transaction, number):
        self.calls, self.connection, self.transaction, self.number = calls, connection, transaction, number
        self.state = "new"              # then proceeding, alerting, active, ending, over
        self.keys = ""                  # what was pressed meanwhile: 5.5.7
        connection.ended.append(self.over)

    def send(self, kind, *rest):
        self.connection.send(bytes([self.transaction << 4 | gsm.CALLS, kind]) + b"".join(rest))

    def came(self, message):
        """A message of the phone."""
        kind, rest = message[1] & 0x3f, message[2:]
        if kind == RELEASE_COMPLETE:
            self.end()
        elif kind == RELEASE:
            self.send(RELEASE_COMPLETE)
            self.end()
        elif kind == STATUS_ENQUIRY:
            self.send(STATUS, cause(ENQUIRED), bytes([0xc0 | STATES[self.state]]))
        elif self.state == "ending":
            pass                                # all else is too late
        elif kind == DISCONNECT:                # 5.4.3
            self.state = "ending"
            self.send(RELEASE, bytes([CAUSE]), cause(NORMAL))
        elif kind == START_TONE:
            key = elements(rest).get(KEYPAD, b"")
            self.keys += key.decode("ascii", "replace")
            self.send(START_TONE_ACKNOWLEDGE, bytes([KEYPAD]), key)
        elif kind == STOP_TONE:
            self.send(STOP_TONE_ACKNOWLEDGE)
        elif kind == CONFIRMED and self.state == "new":
            self.state = "proceeding"
            self.connection.assign(self.on_channel_for_ringing)
        elif kind == ALERTING and self.state == "proceeding":
            self.state = "alerting"
        elif kind == CONNECT and self.state in ("proceeding", "alerting"):
            self.send(CONNECT_ACKNOWLEDGE)
            self.active()
        elif kind == CONNECT_ACKNOWLEDGE:
            pass
        elif kind in REFUSED:                   # a call that waits isn't there
            self.send(REFUSED[kind], cause(NOT_IMPLEMENTED))

    # the phone calls

    def begin(self):
        """5.2.1: the phone has said whom it wants. It rings there, and the other party picks up after a while."""
        self.state = "proceeding"
        self.send(PROCEEDING)
        self.connection.assign(self.on_channel)

    def on_channel(self, there):
        if not there:
            self.hang_up(NO_CHANNEL)
        elif self.state == "proceeding":
            self.state = "alerting"
            self.send(ALERTING)
            if self.calls.picks_up is not None:
                self.connection.later(self.calls.picks_up, self.pick_up)

    def pick_up(self):
        if self.state == "alerting":
            self.send(CONNECT)
            self.active()

    # it is called

    def on_channel_for_ringing(self, there):
        if not there:
            self.hang_up(NO_CHANNEL)
        else:
            self.connection.later(RINGS, lambda: self.state in ("proceeding", "alerting") and self.hang_up(NO_ANSWER))

    # both

    def active(self):
        self.state = "active"
        self.connection.speech = Line(self.calls.voice, self.calls.heard)
        self.calls.talking(self)

    def hang_up(self, why=NORMAL):
        """5.4.4: the network's side ends it, and the phone answers with RELEASE."""
        if self.state not in ("ending", "over"):
            self.state = "ending"
            self.send(DISCONNECT, cause(why))

    def end(self):
        """The last message has gone; the phone may leave its channel, if nothing else goes on."""
        if self.state != "over":
            self.over()
            self.connection.done()

    def over(self):
        self.state, self.connection.speech = "over", None
        self.calls.over(self)


class Line:
    """The speech of a call between a phone's channel and the other party: the network's end of the codec."""

    def __init__(self, voice, heard):
        self.voice, self.heard = voice, heard
        self.coder, self.decoder = speech.Coder(), speech.Decoder()
        voice.again()

    def down(self):
        return self.coder.frame(self.voice.next())

    def up(self, frame):
        self.heard(self.decoder.samples(frame))


class Calls:
    def __init__(self, network, voice=None, heard=lambda samples: None, picks_up=PICKS_UP):
        """voice: what the other party says, a speech.Voice; heard gets the samples that it hears.
        picks_up: after how many seconds it does, None for never."""
        self.network, self.voice, self.heard, self.picks_up = network, voice or speech.Voice(), heard, picks_up
        self.calls = {}                 # connection -> Call
        self.log = []                   # every call there was
        network.services[gsm.CALLS] = self.received

    def talking(self, call):
        """Told when a call is connected."""

    def received(self, connection, message):
        """A message of a phone's about a call: network.services."""
        call, transaction, kind = self.calls.get(connection), message[0] >> 4 ^ 8, message[1] & 0x3f
        if call and call.transaction == transaction:
            call.came(message)
        elif not call and kind in (SETUP, EMERGENCY_SETUP) and transaction & 8:
            number = "112" if kind == EMERGENCY_SETUP else number_of(elements(message[2:]).get(CALLED))
            self.new(connection, transaction, number).begin()
        elif kind != RELEASE_COMPLETE:          # 8.3.1: a call that isn't there, or a second one
            connection.send(bytes([transaction << 4 | gsm.CALLS, RELEASE_COMPLETE, CAUSE]) + cause(WRONG_TRANSACTION))

    def new(self, connection, transaction, number):
        call = self.calls[connection] = Call(self, connection, transaction, number)
        self.log.append(call)
        return call

    def over(self, call):
        self.calls.pop(call.connection, None)

    # what the other party does

    def ring(self, number=NUMBER, imsi=None):
        """It calls the phone; what is in the way of that, or None."""
        if self.calls:
            return "is in a call"

        def answered(connection):
            connection.hold()
            call = self.new(connection, 0, number)
            packed = number_bytes(number)
            call.send(SETUP, SPEECH_BEARER, bytes([CALLING, len(packed)]), packed)
        return None if self.network.page(imsi or next(iter(self.network.members)), answered) else "isn't registered"

    def hang_up(self):
        for call in list(self.calls.values()):
            call.hang_up()
