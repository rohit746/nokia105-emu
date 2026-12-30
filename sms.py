"""Short messages in the made-up network: the service centre that takes them
from a phone and brings it others (3GPP TS 23.040), and the two layers that
carry them, as bytes (3GPP TS 24.011, whose sections are named here). It exists
only in the emulator: nobody else gets a message, and none comes from outside.

What goes over the air is a message of the control layer (CP, 7.2), in it one of
the relay layer (RP, 7.3), and in that the message itself (records.Packet).

  centre = Centre(network)
  centre.send("+15550100101", "Hello")     a message for the phone; a long text goes in parts
  centre.messages                          what the phone sent and got: Message
  centre.changed(message)                  is called when there is a new one, or one's state is another

A message waits while the phone is off, busy or has no room for it. A number that
isn't the phone's own belongs to somebody made up who gets the message at once;
only NOBODY's never arrives. One to the phone's own number comes back.
"""
import collections
import datetime

import gsm
import lapdm
import records
import simcard

CP_DATA, CP_ACK, CP_ERROR = 0x01, 0x04, 0x10                    # 8.1.3
DATA_UP, DATA_DOWN, ACK_UP, ACK_DOWN, ERROR_UP, ERROR_DOWN, MEMORY_FREE = range(7)     # 8.2.2; the last is RP-SMMA
USER_DATA = 0x41                                                # 8.2.5.3
NO_SUCH_NUMBER, MEMORY_FULL, NOT_IMPLEMENTED, INVALID = 1, 22, 69, 96              # 8.2.5.4
OTHER_SIDE = 0x80       # in the first byte: whoever didn't begin the transaction is sending (24.007 11.2.3.1.3)
NO_MORE, REPORT_WANTED = 0x04, 0x20                             # 23.040 9.2.3.2 (nothing else waits) and 9.2.3.5
NOBODY = "5550199"
WAITS, DELIVERED, REFUSED = "waits", "delivered", "refused"
BEGINNING = datetime.datetime(2026, 1, 2, 12)                   # the time of a network that nobody gave a clock


def address(number):
    """Who a message is from: a phone number, or a name of up to 11 letters (23.040 9.1.2.5)."""
    if number.strip("+").isdigit() or number and not set(number) - set("0123456789*#"):
        phone = records.Phone.of(number)
        if len(phone.digits) > 20:
            raise ValueError("a number has 20 digits at most")
        return phone._replace(kind=phone.kind | 0x80)
    if not 1 <= len(records.septets_of(number)) <= 11:
        raise ValueError("a sender's name has 1 to 11 letters")
    return records.Phone(number, 0xd0)


def number_of(phone):
    return phone.digits if phone.kind >> 4 & 7 == 5 else str(phone)


def stamp(time):
    """7 bytes, two digits each, the low one first; the last is the time zone: 23.040 9.2.3.11."""
    return bytes(n % 10 << 4 | n // 10 for n in (time.year % 100, time.month, time.day, time.hour, time.minute, time.second, 0))


def incoming(text, sender, time, reference):
    """The Packets of a text for a phone."""
    parts = records.split(text, reference)
    return [part._replace(kind=records.DELIVER, first=part.first & records.HEADER | NO_MORE * (part is parts[-1]), validity=b"",
                          times=(stamp(time),), address=address(sender)) for part in parts]


def check(sender, text):
    """ValueError if a phone can't be sent that."""
    incoming(text, sender, BEGINNING, 1)


def relay_data(reference, centre, packet):
    """RP-DATA for a phone (7.3.1.1): from which centre, and for nobody by name."""
    data, centre = records.packet_bytes(packet), simcard.number_bytes(centre)
    return bytes([DATA_DOWN, reference, *centre[:1 + centre[0]], 0, len(data)]) + data


def relayed(data):
    """(kind, reference, what else) of a phone's message of the relay layer: the
    message's bytes in RP-DATA, the cause in RP-ERROR. ValueError if it is cut off."""
    r = records.Reader(data)
    kind, reference = r.byte() & 7, r.byte()
    if kind == DATA_UP:
        r.take(r.byte())                    # nobody
        r.take(r.byte())                    # the centre that the phone wants, and there is only this one
        return kind, reference, r.take(r.byte())
    if kind == ERROR_UP:
        return kind, reference, r.take(r.byte())[0] & 0x7f
    return kind, reference, None


def state_after(cause):
    """What became of a message, by the cause of 24.011 8.2.5.4 if it was refused."""
    return f"{REFUSED} ({cause})" if cause else DELIVERED


class Message:
    """What was sent, by the phone or to it. number: whose, on the other side."""

    def __init__(self, number, text, from_phone, time, state=WAITS):
        self.number, self.text, self.from_phone, self.time, self.state = number, text, from_phone, time, state

    def way(self):
        return f"{'to' if self.from_phone else 'from'} {self.number}"

    def __str__(self):
        return f"{'phone' if self.from_phone else 'network':7s}  {self.way()}, {self.state}: {self.text!r}"


class Talk:
    """What goes on over one connection."""

    def __init__(self):
        self.ending = set()     # transactions of the phone that only its last CP-ACK is missing from
        self.sending = None     # the parcel that the phone hasn't answered yet
        self.number = 0         # of the next transaction that the network begins


class Centre:
    def __init__(self, network, number=simcard.CENTRE, own=((simcard.OWN_NUMBER, simcard.SUBSCRIBER.imsi),)):
        """own: the numbers of the network's subscribers."""
        self.network, self.number, self.own = network, number, {records.Phone.of(n).digits: (n, imsi) for n, imsi in own}
        self.clock = lambda: BEGINNING
        self.messages = []
        self.waiting = collections.defaultdict(collections.deque)   # IMSI -> [(Packet, what to call when the phone has it or refused it)]
        self.full = set()                                           # phones that have no room
        self.parts = collections.defaultdict(dict)                  # of a long message of the phone: which -> its text
        self.talks = {}
        self.references = self.relays = 0
        network.services[gsm.SHORT_MESSAGES] = self.received
        network.arrived.append(self.call)

    def changed(self, message):
        """Told of each message that is new, and when its state changes."""

    def send(self, sender, text, imsi=simcard.SUBSCRIBER.imsi):
        """A text for a phone, now or as soon as it can take it. ValueError if there can't be such a one."""
        packets = incoming(text, sender, self.clock(), self.references % 255 + 1)
        self.references += len(packets) > 1
        message = Message(sender, text, False, self.clock())
        left = [len(packets)]

        def answered(cause):
            left[0] -= 1
            if cause:
                message.state = state_after(cause)
            elif not left[0] and message.state == WAITS:
                message.state = DELIVERED
            else:
                return
            self.changed(message)
        self.waiting[imsi].extend((packet, answered) for packet in packets)
        self.messages.append(message)
        self.changed(message)
        self.call(imsi)
        return message

    def call(self, imsi):
        """Get a phone that something waits for on a channel, until it has all."""
        if self.waiting[imsi] and imsi not in self.full:
            self.network.page(imsi, self._reached, lambda: self.call(imsi))

    def _reached(self, connection):
        self._next(connection)
        if not connection.uses:
            connection.release()

    def _talk(self, connection):
        if connection not in self.talks:
            self.talks[connection] = Talk()

            def ended():
                del self.talks[connection]
                self.call(connection.member.subscriber.imsi)        # what it didn't get to
            connection.ended.append(ended)
        return self.talks[connection]

    def _next(self, connection):
        """The next message for the phone, unless one is on its way or the phone wants to send more itself."""
        talk, imsi = self._talk(connection), connection.member.subscriber.imsi
        busy = talk.sending or talk.ending or connection.promised == gsm.SHORT_MESSAGES
        if busy or imsi in self.full or not self.waiting[imsi]:
            return
        connection.hold()
        talk.sending = self.waiting[imsi][0]
        self.relays = (self.relays + 1) % 256
        self._control(connection, talk.number << 4 | gsm.SHORT_MESSAGES, relay_data(self.relays, self.number, talk.sending[0]))
        talk.number = (talk.number + 1) % 7

    def _control(self, connection, head, data=None):
        """CP-DATA, or CP-ACK without data: 7.2."""
        connection.send(bytes([head, CP_ACK] if data is None else [head, CP_DATA, len(data), *data]), lapdm.SHORT_MESSAGES)

    def received(self, connection, message):
        """A message of the control layer from the phone."""
        talk, head = self._talk(connection), message[0]
        kind = gsm.kind_of(message)[1]
        if kind in (CP_ACK, CP_ERROR):
            if head in talk.ending:                     # the phone's transaction is over
                talk.ending.remove(head)
                self._next(connection)
                connection.done()
            elif kind == CP_ERROR and talk.sending and head & OTHER_SIDE:
                self._answered(connection, talk, "error")
        elif kind == CP_DATA:
            self._control(connection, head ^ OTHER_SIDE)
            try:
                kind, reference, rest = relayed(message[3:3 + message[2]])
            except (ValueError, IndexError):
                kind, reference, rest = None, 0, None
            if head & OTHER_SIDE:
                if talk.sending:
                    self._answered(connection, talk, 0 if kind == ACK_UP else rest or INVALID)
            else:
                connection.promised = None              # this is what it asked for
                self._control(connection, head ^ OTHER_SIDE, self._asked(connection, kind, reference, rest))
                talk.ending.add(head)

    def _answered(self, connection, talk, cause):
        """The phone has the message, or doesn't want it."""
        imsi = connection.member.subscriber.imsi
        (_, answered), talk.sending = talk.sending, None
        if cause == MEMORY_FULL:                        # it says when it has room again: 6.3.3
            self.full.add(imsi)
        else:
            self.waiting[imsi].popleft()
            answered(cause)
        self._next(connection)
        connection.done()

    def _asked(self, connection, kind, reference, data):
        """What the phone sent, on the relay layer -> the answer."""
        imsi = connection.member.subscriber.imsi
        cause = 0
        if kind == MEMORY_FREE:
            self.full.discard(imsi)                     # what waits goes out behind this
        elif kind == DATA_UP:
            try:
                packet, _ = records.packet_of(data)
                if packet.kind == records.SUBMIT:
                    self._take(imsi, packet)
                else:
                    cause = NOT_IMPLEMENTED
            except ValueError:
                cause = INVALID
        else:
            cause = INVALID
        return bytes([ERROR_DOWN, reference, 1, cause] if cause else [ACK_DOWN, reference])

    def _take(self, imsi, packet):
        """A message of the phone, or a part of one."""
        time, number = self.clock(), number_of(packet.address)

        def answered(cause):                            # by who gets it
            if packet.first & REPORT_WANTED:            # 23.040 9.2.2.3
                done = stamp(self.clock())
                report = records.Packet(records.REPORT, 2 | NO_MORE, packet.reference, packet.address, times=(stamp(time), done),
                                        validity=b"", status=0x41 if cause else 0)       # 9.2.3.15: it has it, or it can't be done
                self.waiting[imsi].append((report, lambda cause: None))
        cause = NO_SUCH_NUMBER if packet.address.digits == NOBODY else 0
        self._note(imsi, packet, number, time, state_after(cause))
        _, there = self.own.get(packet.address.digits, (None, None))
        if there:
            sender = next(n for n, whose in self.own.values() if whose == imsi)
            copy = packet._replace(kind=records.DELIVER, first=packet.first & records.HEADER | NO_MORE, validity=b"",
                                   times=(stamp(time),), address=address(sender))
            self.waiting[there].append((copy, answered))
            if there != imsi:
                self.call(there)
        else:
            answered(cause)

    def _note(self, imsi, packet, number, time, state):
        """Keep it with its other parts."""
        text = packet.text if isinstance(packet.text, str) else f"data: {bytes(packet.text).hex()}"
        if packet.part:
            reference, count, which = packet.part
            parts = self.parts[imsi, number, reference, count]
            parts[which] = text
            if len(parts) < count:
                return
            text = "".join(text for _, text in sorted(self.parts.pop((imsi, number, reference, count)).items()))
        self.messages.append(Message(number, text, True, time, state))
        self.changed(self.messages[-1])
