"""A simulated computer for the phone's USB port (usb.py), on with --computer or
the key "computer". It does what every computer does with a new device: resets the
bus, reads the descriptors, gives the device an address and chooses its
configuration. It opens nothing after that; tools/drivers.py has it talk to the
phone's functions.

OUT/usb.log says what it asked and how much came back. Of the contents it has only
what the descriptors say about the device's kind: never a text, which can be the
phone's serial number. The host doesn't ask for that one at all.
"""
from typing import NamedTuple

DEVICE, CONFIGURATION, TEXT, INTERFACE, ENDPOINT = 1, 2, 3, 4, 5
GET_DESCRIPTOR, SET_ADDRESS, SET_CONFIGURATION = 6, 5, 9
TO_COMPUTER = 0x80
SETTLE_MS, RESET_MS, RECOVER_MS = 100, 50, 10       # USB 2.0, 7.1.7.3 and 7.1.7.5
ADDRESS_MS = 2                  # 9.2.6.3
GIVE_UP_MS = 5000               # 9.2.6.1
TRIES = 3
PER_MS = 4                      # how many packets it moves or tries for in a ms
PACKET_BYTES = 64
ADDRESS = 5                     # any will do


class Silent(Exception):
    """The phone didn't answer."""


class Interface(NamedTuple):
    number: int
    kind: int               # class: 8 for a disk, 0xff for the maker's own
    sending: int            # its bulk endpoints
    receiving: int


def interfaces(configuration):
    """The interfaces in the bytes of a configuration."""
    found, at = [], 0
    while at + 1 < len(configuration) and configuration[at] >= 2:
        fields = configuration[at:at + configuration[at]]
        if fields[1] == INTERFACE:
            found.append(Interface(fields[2], fields[5], 0, 0))
        elif fields[1] == ENDPOINT and found:
            way = "sending" if fields[2] & TO_COMPUTER else "receiving"
            found[-1] = found[-1]._replace(**{way: fields[2] & 0xf})
        at += configuration[at]
    return found


class Computer:
    """What is to happen next is a generator, which gives the time until it goes
    on, in blocks. then, if there is one, gets the computer when the phone has its
    configuration, and gives another generator to go on with."""

    def __init__(self, machine, usb, log, then=None):
        self.m, self.usb, self.log, self.then = machine, usb, log, then
        self.step = machine.blocks_per_ms // PER_MS
        self.address = 0
        self.interfaces = []        # once the phone has its configuration
        self.work = self.event = None

    # called by the port

    def came(self):
        self.log("the phone shows up")
        self.start(self.enumerate())

    def gone(self):
        self.log("the phone is gone")
        self.start(None)
        self.interfaces = []

    def start(self, work):
        if self.event:
            self.m.cancel(self.event)
        self.work, self.event = work, work and self.m.schedule(1, self.go_on)

    def go_on(self):
        self.event = None
        work = self.work
        try:
            wait = next(work)
        except StopIteration:
            return
        except Silent as what:
            self.log(f"gave up: {what}")
            return
        if self.work is work:       # what it did can have made the phone go
            self.event = self.m.schedule(max(1, wait), self.go_on)

    # what it does

    def wait(self, ms):
        yield ms * self.m.blocks_per_ms

    def until(self, what, attempt, ms=GIVE_UP_MS):
        """Has a go at something until it gives neither None nor False."""
        for _ in range(ms * PER_MS):
            result = attempt()
            yield self.step
            if result is not None and result is not False:
                return result
        raise Silent(what)

    def ask(self, kind, request, value=0, index=0, length=0, data=b"", ms=GIVE_UP_MS):
        """A request at endpoint 0; the answer."""
        what = f"request {kind:02x} {request:02x} {value:04x} {index:04x}"
        size = len(data) or length
        packet = bytes((kind, request)) + b"".join(n.to_bytes(2, "little") for n in (value, index, size))
        yield from self.until(what, lambda: self.usb.request(self.address, packet), ms)
        if data:
            yield from self.send(0, data, ms)
        answer = b""
        if kind & TO_COMPUTER and length:
            answer = yield from self.receive(0, length, ms)
        yield from self.until(what, lambda: self.usb.acknowledged(self.address), ms)
        self.log(f"{what}: {f'{len(data)} bytes sent' if data else f'{len(answer)} of {length} bytes'}")
        return answer

    def send(self, endpoint, data, ms=GIVE_UP_MS):
        for at in range(0, len(data), PACKET_BYTES):
            packet = data[at:at + PACKET_BYTES]
            yield from self.until(f"{len(data)} bytes to endpoint {endpoint}",
                                  lambda: self.usb.give(self.address, endpoint, packet), ms)

    def receive(self, endpoint, length, ms=GIVE_UP_MS):
        """Up to length bytes; a packet that isn't full is the last."""
        data = b""
        while len(data) < length:
            packet = yield from self.until(f"data from endpoint {endpoint}",
                                           lambda: self.usb.take(self.address, endpoint), ms)
            data += packet
            if len(packet) < PACKET_BYTES:
                break
        return data

    def descriptor(self, kind, length, index=0, language=0):
        answer = yield from self.ask(TO_COMPUTER, GET_DESCRIPTOR, kind << 8 | index, language, length)
        if len(answer) < 2 or answer[1] != kind:
            raise Silent(f"no descriptor of kind {kind}")
        return answer

    def reset(self):
        self.log("resets the bus")
        self.address = 0
        self.usb.bus_reset()
        yield from self.wait(RESET_MS + RECOVER_MS)

    def enumerate(self):
        yield from self.wait(SETTLE_MS)
        for left in reversed(range(TRIES)):
            try:
                yield from self.reset()
                yield from self.descriptor(DEVICE, 64)      # how big a packet may be
                break
            except Silent as what:
                self.log(f"no answer: {what}")
                if not left:
                    raise
        yield from self.reset()
        yield from self.ask(0, SET_ADDRESS, ADDRESS)
        self.address = ADDRESS
        yield from self.wait(ADDRESS_MS)
        device = yield from self.descriptor(DEVICE, 18)
        maker, product, texts = int.from_bytes(device[8:10], "little"), int.from_bytes(device[10:12], "little"), device[14:16]
        head = yield from self.descriptor(CONFIGURATION, 9)
        configuration = yield from self.descriptor(CONFIGURATION, int.from_bytes(head[2:4], "little"))
        if any(texts):
            languages = yield from self.descriptor(TEXT, 255)
            for index in filter(None, texts):       # of the maker and the product
                yield from self.descriptor(TEXT, 255, index, int.from_bytes(languages[2:4], "little"))
        yield from self.ask(0, SET_CONFIGURATION, configuration[5])
        self.interfaces = interfaces(configuration)
        self.log(f"device {maker:04x}:{product:04x} is configured: " + "; ".join(
            f"interface {i.number} class {i.kind:02x}, endpoint {i.sending} sends, {i.receiving} receives"
            for i in self.interfaces))
        if self.then:
            yield from self.then(self)
