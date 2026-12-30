"""Cells of the made-up network (network.py), as a phone hears them: which block
comes in which frame, and what becomes of what the phone sends (3GPP TS 45.002,
once GSM 05.02). They exist only in the emulator: the DSP's model (dsp.py) asks
them what is on the air, and there is no air.

A cell has one channel of the 900 MHz band and uses its slot 0, whose 51 frames
hold everything (45.002 6.4.1, the combination v): the bursts that say where
and when it is, the system information, three blocks of the common channel, and
SDCCH/4, four channels for one phone each, with a slow one beside every one.
Its other slots are a full rate traffic channel each, whose 26 frames hold six
blocks, one frame for the slow channel and an idle one (the combination i).

  made_up() the network that --cell starts, with two cells
  Cell      what the DSP needs: level, time, frame(), sync(), downlink(), uplink() and access()
  Channel   an SDCCH: its links (lapdm.py), its cipher and its slow channel, for a Connection of network.py
  Traffic   a full rate traffic channel, which has speech too

Frames have the cell's own number, which begins again after three and a half
hours; what has to last for a while counts by `clock`, which doesn't. Nothing
happens in a cell by itself: it goes on when a phone listens or sends.
"""
import collections

import callcontrol
import gsm
import lapdm
import network

HYPERFRAME = 2048 * 26 * 51             # 45.002 4.3.3: then the numbers begin again

# The last frame of each block among the 51, or the 102 of the slow channels: 45.002 clause 7, tables 1 and 3
SYNC = range(1, 51, 10)
BROADCAST, COMMON = 5, (9, 15, 19)
DOWN, UP = {25: 0, 29: 1, 35: 2, 39: 3}, {40: 0, 44: 1, 50: 2, 3: 3}
SLOW_DOWN, SLOW_UP = {45: 0, 49: 1, 96: 2, 100: 3}, {60: 0, 64: 1, 9: 2, 13: 3}
ACCESS = frozenset({4, 5, *range(14, 37), 45, 46})
SLOTS = range(1, 8)                     # those with a traffic channel
SPEECH = frozenset({3, 7, 11, 16, 20, 24})      # the last frame of its blocks among the 26: table 1

RESERVED = 1                    # blocks of the common channel that aren't for paging
PAGING_MULTIFRAMES = 2          # a phone's own paging block comes with every second multiframe
PAGES = 8                       # how often a phone is called
NOT_TAKEN = 51 * 13             # frames until a channel is free again that nobody took: T3101, 3 s
NOT_LEFT = 51 * 21              # or that nobody left after its release: T3109, 5 s
AFTERWARDS = 51 * 2             # and after a goodbye, so that the answer to it gets out: T3111, 0.5 s
FULL_POWER, ADVANCE = network.FULL_POWER, 0      # what a phone sends with, and the timing advance beside the mast
LEVELS = -110, -47              # what a phone can tell apart, in dBm: 45.008 8.1.4


class Channel:
    """One SDCCH while a phone has it."""

    def __init__(self, cell, number):
        self.cell, self.number = cell, number
        self.since, self.leaving = cell.clock, None     # when it was given, and when it is free again
        self.taken = False
        self.expected = self.used = None                # (algorithm, key): which cipher may come, and which has
        self.links = {}
        self.connection = cell.network.connect(self)
        self._link(lapdm.SIGNALLING)
        self.report = None                              # the phone's last measurement report

    @property
    def now(self):
        return self.cell.clock

    def _link(self, sapi):
        if sapi not in self.links:
            self.links[sapi] = lapdm.Link(sapi, lambda message: self.connection.received(message, sapi),
                                          lambda message: self._opened(message, sapi), lambda: self._closed(sapi))
        return self.links[sapi]

    def _opened(self, message, sapi):
        self.taken = True
        if message:
            self.connection.received(message, sapi)

    def _closed(self, sapi):
        if sapi == lapdm.SIGNALLING:
            self.leaving = self.now + AFTERWARDS

    def ends(self):
        """It is free again."""
        self.connection.over()

    # for the connection

    def traffic(self):
        """A traffic channel to go to, as a gsm.Dedicated, or None when all are taken."""
        cell = self.cell
        slot = next((slot for slot in SLOTS if slot not in cell.traffic), None)
        if slot is None:
            return None
        cell.traffic[slot] = Traffic(self, slot)
        return gsm.Dedicated(gsm.TRAFFIC, slot, cell.colours & 7, cell.channel)

    def send(self, message, sapi=lapdm.SIGNALLING):
        self._link(sapi).send(message)

    def cipher(self, algorithm, key):
        """44.018 3.4.7: from now on what the phone sends may be ciphered; the
        network ciphers when the first such block has come."""
        self.expected = algorithm, key

    def release(self):
        """The release goes out; the phone says goodbye, or its time is over."""
        self.leaving = self.now + NOT_LEFT

    # on the air

    def down(self):
        """The next block for the phone. While it has no traffic channel its short
        messages go here too (24.011 2.2), and before the end of the connection."""
        for sapi in sorted(self.links, reverse=True):
            frame = self.links[sapi].next(self.now)
            if frame:
                return lapdm.pack(frame)
        return lapdm.empty()

    def slow_down(self):
        """And on the slow channel, which begins with the power and the timing
        advance: system information (44.018 3.4.1.1)."""
        frame = lapdm.Frame(lapdm.SIGNALLING, True, lapdm.UI, self.cell.beside[self.cell.now // 102 % 2])
        return bytes([FULL_POWER, ADVANCE]) + lapdm.pack(frame, 21)

    def came(self, data, cipher):
        """A block of the phone."""
        if cipher is not None and cipher == self.expected:
            self.used = cipher
        elif cipher != self.used:
            return                      # noise, for who has another key
        frame = lapdm.unpack(data)
        if frame:
            self._link(frame.sapi).receive(frame)

    def slow_came(self, data, cipher):
        if cipher not in (self.used, self.expected):
            return
        frame = lapdm.unpack(data[2:])
        if not frame:
            return
        report = gsm.report_of(frame.info) if frame.kind == lapdm.UI else None
        if report:
            self.report = report
            self.cell.network.note("phone", frame.info, self.connection)
        else:
            self._link(frame.sapi).receive(frame)

    def over(self):
        """Whether it is free again."""
        self.connection.tick()
        if self.leaving is None and not self.taken and self.now - self.since > NOT_TAKEN:
            return True
        return self.leaving is not None and self.now >= self.leaving


class Traffic(Channel):
    """A traffic channel. A message for the phone goes in place of 20 ms of
    speech, and so it is the other way (45.003 4.2). Until the phone has come,
    the connection is still the old channel's."""

    def __init__(self, before, slot):
        self.before, self.slot = before, slot
        self.cell, self.connection = before.cell, before.connection
        self.since, self.leaving, self.taken = self.cell.clock, None, False
        self.used = self.expected = before.used         # 44.018 3.4.3.1: the cipher goes on
        self.links, self.report = {}, None
        self._link(lapdm.SIGNALLING)

    def _opened(self, message, sapi):
        if not self.taken:
            self.connection.channel = self
            self.cell.leave(self.before)
        super()._opened(message, sapi)

    def ends(self):
        if self.connection.channel is self:
            self.connection.over()

    def _link(self, sapi):
        if sapi not in self.links:
            self.links[sapi] = lapdm.Link(sapi, lambda message: self.connection.received(message, sapi),
                                          lambda message: self._opened(message, sapi), lambda: self._closed(sapi),
                                          lapdm.INFO_FAST if sapi == lapdm.SIGNALLING else lapdm.INFO_SLOW)
        return self.links[sapi]

    def slow_down(self):
        """Short messages go here, beside speech: 24.011 2.2."""
        link = self.links.get(lapdm.SHORT_MESSAGES)
        frame = link.next(self.now) if link else None
        return bytes([FULL_POWER, ADVANCE]) + lapdm.pack(frame, 21) if frame else super().slow_down()

    def down(self):
        frame = self.links[lapdm.SIGNALLING].next(self.now)
        if frame:
            return lapdm.pack(frame)
        speech = self.connection.speech
        return speech.down() if speech else None

    def came(self, data, cipher):
        if len(data) == gsm.BLOCK:
            super().came(data, cipher)
        elif cipher == self.used and self.connection.speech:
            self.connection.speech.up(data)


def sync_burst(colours, frame):
    """What a synchronisation burst says, 25 bits: 44.018 9.1.30a. The DSP gives
    them to the ARM in 4 bytes, the last bit alone (0x0405767e)."""
    t1, t2, t3 = frame // 1326, frame % 26, (frame % 51 - 1) // 10
    return bytes([colours << 2 | t1 >> 9, t1 >> 1 & 0xff, (t1 & 1) << 7 | t2 << 2 | t3 >> 1, t3 & 1])


class Cell:
    """channel: 1 to 124; colours: the cell's code, 8 times its network's colour
    and its own; level: how loud it is, in sixteenths of a dB over -110 dBm;
    begins, time: its frame number when the phone is switched on, and how many
    quarter bits later than another cell's its frames begin."""

    def __init__(self, net, channel, colours, identity, level=60 << 4, neighbours=(), begins=0, time=0):
        self.network, self.channel, self.colours, self.level = net, channel, colours, level
        self.begins, self.time = begins, time
        self.now, self.clock = begins, 0
        self.channels = [None] * 4
        self.traffic = {}                       # slot -> Traffic
        self.common = collections.deque()       # blocks that wait for the common channel
        self.called = {}                        # IMSI -> [identity, how often it is still called]
        access, selection = gsm.Access(), gsm.Selection()
        permitted = 1 << (colours >> 3)
        self.info = gsm.info_1([channel], access), gsm.info_2(neighbours, permitted, access), \
            gsm.info_3(identity, net.area, gsm.control_channel(PAGING_MULTIFRAMES, RESERVED, net.update_after), selection, access), \
            gsm.info_4(net.area, selection, access)
        self.beside = gsm.info_5(neighbours), gsm.info_6(identity, net.area, permitted)
        net.cells.append(self)

    def frame(self, ticks):
        """The number of its frame, so many frames after the phone was switched on."""
        return (self.begins + ticks) % HYPERFRAME

    def phone_is_on_again(self):
        """The phone was switched off, so its count of the frames begins again, and nobody is on a channel."""
        self.begins = self.now
        for channel in (*self.channels, *self.traffic.values()):
            if channel:
                channel.ends()
        self.channels = [None] * 4
        self.traffic.clear()
        self.common.clear()

    def _at(self, frame):
        """Time has come to a frame: what has run out ends."""
        self.clock += (frame - self.now) % HYPERFRAME
        self.now = frame
        for n, channel in enumerate(self.channels):
            if channel and channel.over():
                self.channels[n] = None
                channel.ends()
        for slot, channel in list(self.traffic.items()):
            if channel.over() and self.traffic.pop(slot, None):
                channel.ends()

    def leave(self, before):
        """The phone is on another channel now, so this one is free."""
        self.channels = [None if channel is before else channel for channel in self.channels]

    # what is heard

    def sync(self, frame):
        """The synchronisation burst in a frame, or None; a frequency burst comes before each."""
        return sync_burst(self.colours, frame) if frame % 51 in SYNC else None

    def downlink(self, frame, slot=0):
        """(the block whose last burst is in a frame, the cipher it is sent with), or None."""
        self._at(frame)
        place, slow = frame % 51, frame % 102
        if slot:
            return self._traffic(frame, slot)
        if place == BROADCAST:
            return self.info[(0, 1, 2, 3, 2, 3, 2, 3)[frame // 51 % 8]], None       # 45.002 6.3.1.3
        if place in COMMON:
            return self._common(frame, COMMON.index(place)), None
        number = DOWN.get(place, SLOW_DOWN.get(slow))
        if number is None:
            return None
        channel = self.channels[number]
        if not channel:
            return lapdm.empty() if place in DOWN else None, None
        data = channel.down() if place in DOWN else channel.slow_down()
        return data, channel.used

    def _traffic(self, frame, slot):
        channel = self.traffic.get(slot)
        if channel and frame % 26 in SPEECH:
            return channel.down(), channel.used
        if channel and frame % 104 == slow_ends(slot):
            return channel.slow_down(), channel.used
        return None

    def _common(self, frame, place):
        """A block of the common channel. The first are for assignments only, the
        others are paging blocks, which assignments may take too (44.018 3.3.2.1.1)."""
        if place >= RESERVED:
            calls = [imsi for imsi in self.called if paging_place(imsi) == (frame // 51 % PAGING_MULTIFRAMES, place)]
            if calls:
                for imsi in calls[:2]:
                    self.called[imsi][1] -= 1
                block = gsm.paging(*(self.called[imsi][0] for imsi in calls[:2]))
                self.network.note("network", block[1:])
                for imsi in calls[:2]:
                    if not self.called[imsi][1]:
                        self.network.unanswered(imsi)
                return block
        return self.common.popleft() if self.common else gsm.paging()

    # what the phone sends

    def access(self, frame, asked, colours, slot=0):
        """An access burst: asked is its byte (44.018 9.1.8). Who gets a channel hears it on the common channel."""
        self._at(frame)
        if slot or colours != self.colours or frame % 51 not in ACCESS:
            return
        self.network.asked(asked, frame)
        free = next((n for n, channel in enumerate(self.channels) if not channel), None)
        if free is None:
            answer = gsm.immediate_reject(asked, frame)
        else:
            self.channels[free] = Channel(self, free)
            channel = gsm.Dedicated(gsm.SDCCH_4 + free, 0, self.colours & 7, self.channel)
            answer = gsm.immediate_assignment(channel, asked, frame, ADVANCE)
        self.common.append(answer)
        self.network.note("network", answer[1:])

    def uplink(self, frame, data, cipher=None, slot=0):
        """A block whose last burst was sent in a frame, with the cipher (algorithm, key) or None."""
        self._at(frame)
        if slot:
            channel = self.traffic.get(slot)
            if channel and frame % 26 in SPEECH:
                channel.came(data, cipher)
            elif channel and frame % 104 == slow_ends(slot):
                channel.slow_came(data, cipher)
            return
        place, slow = frame % 51, frame % 102
        number = UP.get(place, SLOW_UP.get(slow))
        channel = self.channels[number] if number is not None else None
        if channel and place in UP:
            channel.came(data, cipher)
        elif channel:
            channel.slow_came(data, cipher)

    # calling a phone

    def page(self, imsi, identity):
        self.called[imsi] = [identity, PAGES]

    def page_ends(self, imsi):
        self.called.pop(imsi, None)


def made_up(level=-60):
    """A network with two cells next to each other, the second 15 dB weaker; level: of the first, in dBm."""
    low, high = LEVELS
    if not low <= level <= high:
        raise ValueError(f"a phone hears from {low} to {high} dBm")
    net, channels = network.Network(), (20, 33)
    net.calls = callcontrol.Calls(net)
    Cell(net, channels[0], 0o11, 1, level - low << 4, channels, begins=1_000_000)
    Cell(net, channels[1], 0o12, 2, max(level - 15 - low, 0) << 4, channels, begins=2_000_000, time=1234)
    return net


def slow_ends(slot):
    """The last frame of a traffic channel's slow block among 104: 45.002 clause 7, table 1."""
    return (12 + 13 * slot + 78) % 104


def paging_place(imsi):
    """(which multiframe, which block of the common channel) a phone listens to: 45.002 6.5.2 and 6.5.3."""
    blocks = len(COMMON) - RESERVED
    group = int(imsi[-3:]) % (blocks * PAGING_MULTIFRAMES)
    return group // blocks, RESERVED + group % blocks
