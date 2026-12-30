"""A made-up GSM network of one location area: what it says to a phone on layer
3 and what it knows of its subscribers (3GPP TS 24.008 and 44.018, whose
messages are in gsm.py). It exists only in the emulator: the cells (cell.py)
carry its messages, and nothing of it is sent anywhere.

It takes the subscriber of the made-up SIM card (simcard.py), checks who it is
(24.008 4.3.2), turns the cipher on (44.018 3.4.7), registers it (24.008
4.4.4), gives it a TMSI and tells it the network's name (4.3.6).

  Network     its subscribers and what goes on
  Connection  what goes on with one phone on a channel of its own (44.018 3.4)

What comes on top (short messages, calls, supplementary services) plugs in here
and doesn't need to know of cells or of the DSP:

  network.services[protocol] = handler    protocol: gsm.CALLS, SHORT_MESSAGES or SERVICES
      handler(connection, message)        gets the messages of that protocol; the phone asks for the first
                                          connection itself (CM SERVICE REQUEST), which is refused while nobody
                                          takes its service
  network.page(imsi, then, lost)          calls a phone, and then(connection) when it has answered, or lost() when it hasn't;
                                          at once if it is on a channel already
  network.arrived                         a list of functions to call with the IMSI of a phone that has registered
  connection.send(message, sapi)          a message for the phone; sapi 3 for short messages (lapdm.py)
  connection.release()                    the end; the handler has to say so
  connection.hold(), connection.done()    or it says when it begins and ends something, and the last one's end is the
                                          connection's. What the phone asked for holds it already
  connection.assign(then)                 a traffic channel in place of the one it has: then(whether that worked)
  connection.speech                       what it carries besides messages: an object with down(), 20 ms of speech for
                                          the phone in the bytes of its codec or None, and up(frame) (callcontrol.py)
  connection.later(seconds, function)     while it lasts
  connection.ended                        a list of functions to call when it is over
"""
import collections
import hashlib

import gsm
import lapdm
import simcard

NAME, SHORT_NAME = "Made-up Net", "Made-up"
AREA = gsm.Area("001", "01", 0x0101)
FRAMES = 1000 * 26 / 120                    # in a second
PATIENCE = round(10 * FRAMES)               # how long a phone has for an answer; T3260 and its like are 12 s at most
ALGORITHM = 1                               # A5/1
FULL_POWER = 5                              # what a phone is told to send with: 33 dBm (45.005 4.1.1)
SERVICE_OF = {1: gsm.CALLS, 2: gsm.CALLS, 4: gsm.SHORT_MESSAGES, 8: gsm.SERVICES}    # 24.008 10.5.3.3
UNKNOWN_SUBSCRIBER, SERVICE_NOT_SUPPORTED = 2, 32       # 24.008 10.5.3.6


class Member:
    """What the network knows of a subscriber."""

    def __init__(self, subscriber):
        self.subscriber = subscriber
        self.registered = False
        self.tmsi = None
        self.sequence, self.key = 7, None       # the number of its key for the air, 7 for none, and the key
        self.cell = None                        # where it registered last


class Connection:
    """One phone on a channel of its own. The channel (cell.py) has
    send(message, sapi), cipher(algorithm, key), release(), its cell, now, a count of frames, and
    traffic(), a description of another channel that the phone may go to. channel changes when it is there."""

    def __init__(self, network, channel):
        self.network, self.channel = network, channel
        self.member = None
        self.work = None            # the procedure that goes on: a generator, which yields what it waits for
        self.wanted = None          # (protocol, type), and since when
        self.since = 0
        self.releasing = False
        self.secured = False        # it is known who the phone is, and the air is ciphered
        self.uses = 0               # how many things go on
        self.promised = None        # the protocol that the phone asked for last; whoever takes it may clear it
        self.ended = []
        self.speech = None
        self.due = []               # (frame, function) of later()

    def send(self, message, sapi=lapdm.SIGNALLING):
        self.network.note("network", message, self)
        self.channel.send(message, sapi)

    def release(self, cause=0):
        if not self.releasing:
            self.releasing = True
            self.send(gsm.channel_release(cause))
            self.channel.release()

    def hold(self):
        self.uses += 1

    def done(self):
        self.uses -= 1
        if self.uses < 1:
            self.release()

    def later(self, seconds, function):
        self.due.append((self.channel.now + round(seconds * FRAMES), function))

    def assign(self, then):
        self._go_on(self._assignment(then))

    def _assignment(self, then):
        """44.018 3.4.3: a phone that doesn't get to the new channel comes back to the old one and says so."""
        channel = self.channel.traffic()
        if not channel:
            then(False)
            return
        self.send(gsm.assignment_command(channel, FULL_POWER))
        answer = yield gsm.RADIO, gsm.ASSIGNMENT_COMPLETE
        then(gsm.kind_of(answer) == (gsm.RADIO, gsm.ASSIGNMENT_COMPLETE))

    # what the channel says

    def received(self, message, sapi=lapdm.SIGNALLING):
        """A whole message of the phone."""
        network = self.network
        network.note("phone", message, self)
        kind = gsm.kind_of(message)
        if self.releasing:
            return
        if self.work is None and self.member is None:
            self._go_on(network.first(self, message))
        elif kind == self.wanted or self.wanted == (gsm.RADIO, gsm.ASSIGNMENT_COMPLETE) and kind == (gsm.RADIO, gsm.ASSIGNMENT_FAILURE):
            self._go_on(self.work, message)
        elif kind == (gsm.MOBILITY, gsm.SERVICE_REQUEST) and self.work is None:     # another one on the same channel
            self._go_on(network.service(self, gsm.request_of(message)))
        elif kind[0] in network.services:
            network.services[kind[0]](self, message)

    def _go_on(self, work, message=None):
        self.work, self.since = work, self.channel.now
        try:
            self.wanted = work.send(message)
        except StopIteration:
            self.work = self.wanted = None

    def tick(self):
        """Time goes by: a phone that doesn't answer is let go."""
        if self.work and self.channel.now - self.since > PATIENCE:
            self.work = self.wanted = None
            self.release(cause=3)               # timer expired: 44.018 10.5.2.31
        for item in [item for item in self.due if item[0] <= self.channel.now]:
            if item in self.due and not self.releasing:
                self.due.remove(item)
                item[1]()

    def over(self):
        """The channel is gone."""
        self.releasing = True
        self.work = self.wanted = None
        self.network.connections.remove(self)
        self.due.clear()
        for function in self.ended:
            function()
        self.ended = []


class Network:
    def __init__(self, subscribers=(simcard.SUBSCRIBER,), area=AREA, name=NAME, short_name=SHORT_NAME, algorithm=ALGORITHM,
                 update_after=0):
        """update_after: after how many tenths of an hour a phone registers again, 0 for never."""
        self.area, self.name, self.short_name, self.algorithm = area, name, short_name, algorithm
        self.update_after = update_after
        self.members = {who.imsi: Member(who) for who in subscribers}
        self.services = {}
        self.cells = []
        self.connections = []
        self.called = collections.defaultdict(list)     # IMSI -> what to do when the phone answers, and when it doesn't
        self.arrived = []
        self.numbers = 0                                # how many challenges and TMSIs were made

    def note(self, who, message, connection=None):
        """Each message on layer 3 comes by here; who is "phone" or "network"."""
        self.log(f"{who:7s}  {gsm.name_of(message)}  {message.rstrip(bytes([gsm.FILL])).hex()}")

    def asked(self, reference, frame):
        """And each access burst."""
        self.log(f"phone    CHANNEL REQUEST  {reference:02x}, in the frame {frame}")

    def log(self, line):
        """Told of what goes by, in a line; emu.py writes it to network.log."""

    def summary(self):
        """Its line in report.txt."""
        there = [f"{imsi} by the cell {m.cell.channel}" for imsi, m in self.members.items() if m.registered]
        return f"network: {self.name}, registered: {', '.join(there) or 'nobody'}"

    def phone_is_on_again(self):
        for cell in self.cells:
            cell.phone_is_on_again()

    def connect(self, channel):
        """A phone has got a channel of its own."""
        self.connections.append(Connection(self, channel))
        return self.connections[-1]

    def made(self, what, size):
        """Bytes that nobody can guess, but the same in each run."""
        self.numbers += 1
        return hashlib.sha256(f"{what} {self.numbers} of a made-up network".encode()).digest()[:size]

    def member_of(self, identity):
        if identity and identity.kind == gsm.IMSI:
            return self.members.get(identity.value)
        return next((m for m in self.members.values() if identity and identity.kind == gsm.TMSI and m.tmsi == identity.value), None)

    # procedures: each yield waits for a message of a kind

    def first(self, connection, message):
        """The first message on a channel."""
        request = gsm.request_of(message)
        if not request:
            connection.release(cause=0x5f)      # not a message that makes sense here
            return
        member = self.member_of(request.identity)
        if not member and request.identity.kind != gsm.IMSI and request.kind != "detach":
            connection.send(gsm.identity_request())
            answer = yield gsm.MOBILITY, gsm.IDENTITY_RESPONSE
            member = self.member_of(gsm.identity_of(answer[3:3 + answer[2]]) if len(answer) > 2 else None)
        if request.kind == "detach":            # nothing is answered: 24.008 4.3.4.2
            if member:
                member.registered = False
            connection.release()
            return
        if not member:
            if request.kind == "service":
                connection.send(gsm.service_reject(UNKNOWN_SUBSCRIBER))
            elif request.kind != "page":
                connection.send(gsm.update_reject(UNKNOWN_SUBSCRIBER))
            connection.release()
            return
        connection.member = member
        if request.kind == "service":
            yield from self.service(connection, request)
        elif (yield from self.secure(connection, request)):
            if request.kind == "page":
                self.answered(connection)
            else:
                yield from self.register(connection)

    def secure(self, connection, request):
        """Whether the phone is who it says; from then on the air is ciphered."""
        member = connection.member
        if member.key is None or request.sequence != member.sequence:
            challenge = self.made("challenge", 16)
            sequence = (member.sequence + 1) % 7
            answer, key = member.subscriber.authenticate(challenge)
            connection.send(gsm.authentication_request(sequence, challenge))
            response = yield gsm.MOBILITY, gsm.AUTHENTICATION_RESPONSE
            if response[2:6] != answer:
                connection.send(bytes([gsm.MOBILITY, gsm.AUTHENTICATION_REJECT]))
                connection.release()
                return False
            member.sequence, member.key = sequence, key
        if self.algorithm:
            connection.send(gsm.cipher_command(self.algorithm))
            connection.channel.cipher(self.algorithm, member.key)
            yield gsm.RADIO, gsm.CIPHER_COMPLETE
        connection.secured = True
        return True

    def register(self, connection):
        member = connection.member
        tmsi = gsm.Identity(gsm.TMSI, self.made("TMSI", 4).hex())
        connection.send(gsm.update_accept(self.area, tmsi))
        yield gsm.MOBILITY, gsm.IDENTITY_COMPLETE
        member.tmsi, member.registered, member.cell = tmsi.value, True, connection.channel.cell
        connection.send(gsm.information(self.name, self.short_name))
        connection.release()
        for function in self.arrived:
            function(member.subscriber.imsi)

    def service(self, connection, request):
        """The phone wants something: whoever takes it gets its messages."""
        if SERVICE_OF.get(request.service) not in self.services:
            connection.send(gsm.service_reject(SERVICE_NOT_SUPPORTED))
            if not connection.uses:
                connection.release()
            return
        ciphered = self.algorithm and not connection.secured
        if connection.secured or (yield from self.secure(connection, request)):
            connection.hold()
            connection.promised = SERVICE_OF[request.service]
            if not ciphered:                            # else the cipher says it: 24.008 4.5.1.1
                connection.send(gsm.service_accept())

    # calling a phone

    def page(self, imsi, then=lambda connection: connection.release(), lost=lambda: None):
        """Have the cells call a phone; whether it is registered, else nobody is called."""
        member = self.members.get(imsi)
        if not member or not member.registered:
            return False
        there = next((c for c in self.connections if c.member is member and c.secured and not (c.work or c.releasing)), None)
        if there:
            then(there)
            return True
        self.called[imsi].append((then, lost))
        identity = gsm.Identity(gsm.TMSI, member.tmsi) if member.tmsi else gsm.Identity(gsm.IMSI, imsi)
        for cell in self.cells:
            cell.page(imsi, identity)
        return True

    def unanswered(self, imsi):
        """A cell has called for long enough."""
        waiting = self.called.pop(imsi, [])
        for cell in self.cells:
            cell.page_ends(imsi)
        for _, lost in waiting:
            lost()

    def answered(self, connection):
        waiting = self.called.pop(connection.member.subscriber.imsi, [])
        for cell in self.cells:
            cell.page_ends(connection.member.subscriber.imsi)
        for then, _ in waiting:
            then(connection)
        if not waiting:
            connection.release()
