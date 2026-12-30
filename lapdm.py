"""Layer 2 between a phone and its network, LAPDm (3GPP TS 44.006, once GSM
04.06): the network's end of it, for one channel of the made-up cell (cell.py).

A block of a channel has 23 bytes. On the slow channel the first two are the
power and the timing advance, which cell.py takes off. Then come an address, a
control byte, the length of what is carried, and that, up to 20 bytes (N201). A
longer message goes in several blocks, which M marks (6.7.2).

  Link    one connection of the link: SAPI 0 for signalling, 3 for short messages
          receive(frame)   what the phone sent
          send(message)    a message for it, in as many blocks as it needs
          next(now)        the next block to send, or None
  up(message)              is called with each whole message that came
  opened(message)          is called when the link stands: the phone asked for
                           it, with its first message (8.4.1.4), or it said yes
  closed()                 when it is over

Time is a count of frames, which goes in with next().
"""
from typing import NamedTuple

FILL = 0x2b                                 # 5.2: what follows the message in a block
SIGNALLING, SHORT_MESSAGES = 0, 3           # SAPI
INFO_FAST, INFO_SLOW = 20, 18               # N201: the bytes that a block has room for, on an SDCCH and a slow channel: 8.8.3
T200 = 51 * 4                               # frames until a block without an answer is sent again: about a second
N200 = {INFO_FAST: 23, INFO_SLOW: 5}        # and how often again, by the channel: 8.8.2.1
N200_LINK = 5                               # and for the start and the end of the link

# the control byte: 6.4. The poll and final bit is 0x10
POLL = 0x10
SABM, DM, UI, DISC, UA = 0x2f, 0x0f, 0x03, 0x43, 0x63
RR, RNR, REJ = 0x01, 0x05, 0x09


class Frame(NamedTuple):
    sapi: int
    command: bool           # the C/R bit, which each side sets the other way round, taken apart
    control: int
    info: bytes = b""
    more: bool = False      # the message goes on in the next block

    @property
    def is_info(self):
        return not self.control & 1

    @property
    def kind(self):
        """The control byte without the poll bit, or its numbers."""
        if self.is_info:
            return 0
        return self.control & (0x0f if self.control & 3 == 1 else ~POLL & 0xff)

    @property
    def poll(self):
        return bool(self.control & POLL)

    @property
    def sent(self):
        return self.control >> 1 & 7

    @property
    def awaited(self):
        return self.control >> 5


def pack(frame, size=23, from_phone=False):
    """The bytes of a block. In a command the network sets C/R and the phone doesn't: 6.3.2."""
    if len(frame.info) > size - 3:
        raise ValueError(f"{len(frame.info)} bytes, and a block has room for {size - 3}")
    head = frame.sapi << 2 | (frame.command != from_phone) << 1 | 1, frame.control, len(frame.info) << 2 | frame.more << 1 | 1
    return bytes([*head, *frame.info]).ljust(size, bytes([FILL]))


def unpack(data, from_phone=True):
    """The frame in a block, or None when it isn't one (6.2 to 6.6)."""
    if len(data) < 3 or data[0] & 0xe1 != 1 or not data[2] & 1:
        return None
    size = data[2] >> 2
    if size > len(data) - 3:
        return None
    return Frame(data[0] >> 2 & 7, bool(data[0] & 2) != from_phone, data[1], bytes(data[3:3 + size]), bool(data[2] & 2))


def empty(size=23):
    """What the network sends when it has nothing to say: 8.4.2.3."""
    return pack(Frame(SIGNALLING, True, UI), size)


class Link:
    """The network's end of the link. One block at a time waits for its
    answer, as k = 1 says for both SAPIs (8.8.4)."""

    def __init__(self, sapi, up, opened=lambda message: None, closed=lambda: None, room=INFO_FAST):
        self.sapi, self.up, self.opened, self.closed, self.room = sapi, up, opened, closed, room
        self.state = "closed"           # opening, open or closing
        self.replies = []               # frames that go first
        self.waiting = []               # (piece, whether more follows) of the messages to send
        self._start()

    def _start(self):
        self.sent = self.expected = 0   # V(S) and V(R)
        self.open_block = None          # the frame that has to be answered
        self.sent_at, self.tries = None, 0
        self.pieces = b""
        self.greeting = None            # the first message of the phone, by which it knows the answer as its own

    # to the phone

    def send(self, message):
        """A message; the link is opened for it if it isn't."""
        parts = [message[at:at + self.room] for at in range(0, len(message), self.room)] or [b""]
        self.waiting += [(part, n + 1 < len(parts)) for n, part in enumerate(parts)]
        if self.state == "closed":
            self.open()

    def open(self):
        self._start()
        self.state = "opening"
        self._ask(Frame(self.sapi, True, SABM | POLL))

    def close(self):
        """End the link; closed() comes with the phone's answer."""
        self.waiting.clear()
        if self.state != "closed":
            self.state = "closing"
            self._ask(Frame(self.sapi, True, DISC | POLL))

    def _ask(self, frame):
        self.open_block, self.sent_at, self.tries = frame, None, 0

    @property
    def idle(self):
        return not (self.replies or self.waiting or self.open_block)

    def next(self, now):
        """The next frame to send at the frame number now, or None."""
        if self.replies:
            return self.replies.pop(0)
        if not self.open_block and self.waiting and self.state == "open":
            part, more = self.waiting.pop(0)
            self._ask(Frame(self.sapi, True, self.sent << 1, part, more))
        block = self.open_block
        if not block or self.sent_at is not None and now - self.sent_at < T200:
            return None
        if self.tries > (N200[self.room] if block.is_info else N200_LINK):
            self._over()
            return None
        self.sent_at, self.tries = now, self.tries + 1
        if block.is_info:               # what came meanwhile is acknowledged with it
            block = block._replace(control=block.control & 0x0e | (POLL if self.tries > 1 else 0) | self.expected << 5)
        return block

    def _over(self):
        self.state = "closed"
        self.waiting.clear()
        self.replies.clear()
        self._start()
        self.closed()

    # from the phone

    def reply(self, control, info=b""):
        self.replies.append(Frame(self.sapi, False, control, info))

    def receive(self, frame):
        if frame.is_info:
            self._information(frame)
        elif frame.kind in (RR, RNR, REJ):
            self._answered(frame)
            if frame.command and frame.poll and self.state == "open":
                self.reply(RR | POLL | self.expected << 5)
        elif frame.kind == SABM:
            self._asked_for(frame)
        elif frame.kind == DISC:
            if self.state == "closed":
                self.reply(DM | frame.control & POLL)
            else:
                self.reply(UA | frame.control & POLL)
                replies = self.replies[:]
                self._over()
                self.replies = replies
        elif frame.kind == UA and self.state == "opening":
            self.state = "open"
            self.open_block = None
            self.opened(b"")
        elif frame.kind in (UA, DM) and self.state in ("opening", "closing"):
            self._over()
        elif frame.kind == UI:
            if frame.info:
                self.up(frame.info)

    def _asked_for(self, frame):
        """The phone opens the link. With its first message, which the answer
        repeats, so that of two phones on one channel only that one goes on
        (8.4.1.4). The same once more means that it didn't hear the answer."""
        again = self.state == "open" and self.greeting is not None and self.greeting == frame.info
        waiting = self.waiting[:]
        if not again:
            self._start()
            self.state, self.waiting, self.greeting = "open", waiting, frame.info
        self.reply(UA | frame.control & POLL, frame.info)
        if not again:
            self.opened(frame.info)

    def _information(self, frame):
        if self.state != "open":
            if frame.poll:
                self.reply(DM | POLL)
            return
        self._answered(frame)
        if frame.sent != self.expected:         # one that came twice, or after a lost one
            self.reply((RR if frame.sent == self.expected - 1 & 7 else REJ) | frame.control & POLL | self.expected << 5)
            return
        self.expected = self.expected + 1 & 7
        self.reply(RR | frame.control & POLL | self.expected << 5)
        self.pieces += frame.info
        if not frame.more:
            message, self.pieces = self.pieces, b""
            self.up(message)

    def _answered(self, frame):
        """The phone's N(R): it has all before that."""
        if self.open_block and self.open_block.is_info and self.sent_at is not None and frame.awaited == self.sent + 1 & 7:
            self.sent = frame.awaited
            self.open_block = None
