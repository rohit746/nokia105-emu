"""The messages of GSM's layer 3 that the made-up network (network.py) sends and
reads, as bytes: radio resources by 3GPP TS 44.018 (once GSM 04.08), mobility
management by 3GPP TS 24.008. A section named here is one of these two.

A message begins with a byte that says who takes it (the protocol, 24.007
11.2.3.1) and one with its type. What a phone sends has a number in bits 7 and
8 of the type (24.007 11.2.3.2), which kind_of() takes off.

On the broadcast and common channels a block is the message with its length in
front (44.018 10.5.2.19) and filled up with 2b.
"""
from typing import NamedTuple

import records

CALLS, MOBILITY, RADIO, SHORT_MESSAGES, SERVICES = 3, 5, 6, 9, 11       # the protocols

FILL = 0x2b
BLOCK = 23

# types of messages: 44.018 10.4 and 24.008 10.4
SI1, SI2, SI3, SI4, SI5, SI6 = 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e
PAGING_REQUEST_1, PAGING_RESPONSE = 0x21, 0x27
IMMEDIATE_ASSIGNMENT, IMMEDIATE_REJECT = 0x3f, 0x3a
CHANNEL_RELEASE = 0x0d
CIPHER_COMMAND, CIPHER_COMPLETE = 0x35, 0x32
ASSIGNMENT_COMMAND, ASSIGNMENT_COMPLETE, ASSIGNMENT_FAILURE = 0x2e, 0x29, 0x2f
MEASUREMENT_REPORT, CLASSMARK_CHANGE, RADIO_STATUS = 0x15, 0x16, 0x12
DETACH, UPDATE_ACCEPT, UPDATE_REJECT, UPDATE_REQUEST = 0x01, 0x02, 0x04, 0x08
AUTHENTICATION_REJECT, AUTHENTICATION_REQUEST, AUTHENTICATION_RESPONSE = 0x11, 0x12, 0x14
AUTHENTICATION_FAILURE = 0x1c
IDENTITY_REQUEST, IDENTITY_RESPONSE = 0x18, 0x19
IDENTITY_COMMAND, IDENTITY_COMPLETE = 0x1a, 0x1b            # TMSI REALLOCATION
SERVICE_ACCEPT, SERVICE_REJECT, SERVICE_ABORT, SERVICE_REQUEST = 0x21, 0x22, 0x23, 0x24
MOBILITY_STATUS, INFORMATION = 0x31, 0x32

NAMES = {
    (RADIO, PAGING_RESPONSE): "PAGING RESPONSE", (RADIO, CIPHER_COMMAND): "CIPHERING MODE COMMAND",
    (RADIO, CIPHER_COMPLETE): "CIPHERING MODE COMPLETE", (RADIO, CHANNEL_RELEASE): "CHANNEL RELEASE",
    (RADIO, IMMEDIATE_ASSIGNMENT): "IMMEDIATE ASSIGNMENT", (RADIO, IMMEDIATE_REJECT): "IMMEDIATE ASSIGNMENT REJECT",
    (RADIO, ASSIGNMENT_COMMAND): "ASSIGNMENT COMMAND", (RADIO, ASSIGNMENT_COMPLETE): "ASSIGNMENT COMPLETE",
    (RADIO, ASSIGNMENT_FAILURE): "ASSIGNMENT FAILURE",
    (RADIO, PAGING_REQUEST_1): "PAGING REQUEST TYPE 1", (RADIO, MEASUREMENT_REPORT): "MEASUREMENT REPORT",
    (RADIO, CLASSMARK_CHANGE): "CLASSMARK CHANGE", (RADIO, RADIO_STATUS): "RR STATUS",
    (MOBILITY, DETACH): "IMSI DETACH INDICATION", (MOBILITY, UPDATE_ACCEPT): "LOCATION UPDATING ACCEPT",
    (MOBILITY, UPDATE_REJECT): "LOCATION UPDATING REJECT", (MOBILITY, UPDATE_REQUEST): "LOCATION UPDATING REQUEST",
    (MOBILITY, AUTHENTICATION_REJECT): "AUTHENTICATION REJECT",
    (MOBILITY, AUTHENTICATION_REQUEST): "AUTHENTICATION REQUEST",
    (MOBILITY, AUTHENTICATION_RESPONSE): "AUTHENTICATION RESPONSE",
    (MOBILITY, AUTHENTICATION_FAILURE): "AUTHENTICATION FAILURE",
    (MOBILITY, IDENTITY_REQUEST): "IDENTITY REQUEST", (MOBILITY, IDENTITY_RESPONSE): "IDENTITY RESPONSE",
    (MOBILITY, IDENTITY_COMMAND): "TMSI REALLOCATION COMMAND", (MOBILITY, IDENTITY_COMPLETE): "TMSI REALLOCATION COMPLETE",
    (MOBILITY, SERVICE_ACCEPT): "CM SERVICE ACCEPT", (MOBILITY, SERVICE_REJECT): "CM SERVICE REJECT",
    (MOBILITY, SERVICE_ABORT): "CM SERVICE ABORT", (MOBILITY, SERVICE_REQUEST): "CM SERVICE REQUEST",
    (MOBILITY, MOBILITY_STATUS): "MM STATUS", (MOBILITY, INFORMATION): "MM INFORMATION",
    (SHORT_MESSAGES, 0x01): "CP-DATA", (SHORT_MESSAGES, 0x04): "CP-ACK", (SHORT_MESSAGES, 0x10): "CP-ERROR",     # sms.py
    (SERVICES, 0x3b): "REGISTER", (SERVICES, 0x3a): "FACILITY", (SERVICES, 0x2a): "RELEASE COMPLETE",            # ussd.py
}


def kind_of(message):
    """(protocol, type) of a message that a phone sent."""
    if len(message) < 2:
        return None, None
    protocol = message[0] & 15
    return protocol, message[1] if protocol == RADIO else message[1] & 0x3f


def name_of(message):
    protocol, kind = kind_of(message)
    if protocol is None:
        return "a message that is too short"
    return NAMES.get((protocol, kind), f"message {kind:02x} of the protocol {protocol}")


# elements

def digits_bytes(digits):
    """Two decimal digits in a byte, the first one low."""
    digits += "f" * (len(digits) % 2)
    return bytes(int(high + low, 16) for low, high in zip(digits[::2], digits[1::2]))


class Area(NamedTuple):
    """A location area: 24.008 10.5.1.3."""
    country: str
    network: str
    code: int

    def plmn(self):
        third = self.network[2] if len(self.network) == 3 else "f"
        return digits_bytes(self.country + third + self.network[:2])

    def pack(self):
        return self.plmn() + self.code.to_bytes(2, "big")


IMSI, IMEI, IMEISV, TMSI = 1, 2, 3, 4       # kinds of identity: 24.008 10.5.1.4


class Identity(NamedTuple):
    kind: int
    value: str              # the digits, or the TMSI as 8 hexadecimal ones

    def pack(self):
        """Without its length."""
        if self.kind == TMSI:
            return bytes([0xf0 | TMSI]) + bytes.fromhex(self.value)
        packed = digits_bytes("0" + self.value)     # the kind goes in the first half-byte
        return bytes([packed[0] & 0xf0 | (len(self.value) & 1) << 3 | self.kind]) + packed[1:]


NOBODY = b"\xf0"            # an identity that says that there is none


def identity_of(data):
    """The Identity in the bytes behind the length, or None."""
    kind = data[0] & 7 if data else 0
    if kind == TMSI and len(data) == 5:
        return Identity(TMSI, data[1:].hex())
    if kind not in (IMSI, IMEI, IMEISV):
        return None
    digits = f"{data[0] >> 4:x}" + "".join(f"{b & 15:x}{b >> 4:x}" for b in data[1:])
    return Identity(kind, digits if data[0] & 8 else digits[:-1])


def channel_list(channels):
    """The channels of the 900 MHz band in 16 bytes, a bit each: 44.018 10.5.2.1b.2."""
    if any(not 1 <= channel <= 124 for channel in channels):
        raise ValueError("this form of the list has the channels 1 to 124")
    return sum(1 << channel - 1 for channel in channels).to_bytes(16, "big")


class Access(NamedTuple):
    """How phones may ask for a channel: 44.018 10.5.2.29. Emergency calls are
    allowed, and no class is barred."""
    tries: int = 2          # 0 to 3: how often a phone tries again, 1, 2, 4 or 7 times
    spread: int = 7         # 0 to 15: over how many slots it spreads that, here 10
    barred: bool = False    # the cell takes nobody

    def pack(self):
        no_new_try = 1      # a call that is lost isn't taken up again
        return bytes([self.tries << 6 | self.spread << 2 | self.barred << 1 | no_new_try, 0, 0])


class Selection(NamedTuple):
    """When a cell is good enough: 44.018 10.5.2.4."""
    hysteresis: int = 2     # times 2 dB, against cells of another location area
    power: int = 5          # the strongest that a phone may send with at first
    weakest: int = 0        # the level that a phone needs, in dB over -110 dBm

    def pack(self):
        return bytes([self.hysteresis << 5 | self.power, self.weakest])


class Dedicated(NamedTuple):
    """A channel for one phone: 44.018 10.5.2.5, without hopping."""
    kind: int               # the first five bits
    slot: int
    training: int
    channel: int

    def pack(self):
        return bytes([self.kind << 3 | self.slot, self.training << 5 | self.channel >> 8, self.channel & 0xff])


SDCCH_4 = 0b00100           # the first of the four beside the common channel; the last two bits say which
TRAFFIC = 0b00001           # a full rate traffic channel, a slot of its own
FULL_RATE_SPEECH = 0x01     # what it carries: 10.5.2.6, speech of the version 1 (06.10)


def block(message, rest=b"", size=BLOCK):
    """A block of the broadcast or common channels. rest: what the length doesn't count."""
    data = bytes([len(message) << 2 | 1]) + message + rest
    if len(data) > size:
        raise ValueError(f"a block of {len(data)} bytes")
    return data.ljust(size, bytes([FILL]))


# system information: 44.018 9.1.31 to 9.1.40

def info_1(channels, access):
    return block(bytes([RADIO, SI1]) + channel_list(channels) + access.pack())


def info_2(neighbours, permitted, access):
    """permitted: a bit for each colour of a network that a phone reports."""
    return block(bytes([RADIO, SI2]) + channel_list(neighbours) + bytes([permitted]) + access.pack())


def control_channel(paging_multiframes, reserved, update_after):
    """10.5.2.11: phones say when they are switched off; the common channel shares
    its slot with SDCCHs, and reserved of its blocks aren't for paging. A phone's
    paging block comes every paging_multiframes multiframes, and it registers again
    after update_after tenths of an hour, 0 for never."""
    phones_say_goodbye, combined = 1 << 6, 1
    return bytes([phones_say_goodbye | reserved << 3 | combined, paging_multiframes - 2, update_after])


def cell_options(lost_after=24):
    """10.5.2.3: a phone doesn't save power by pauses, and gives a channel up
    after so many blocks of the slow one that it can't read."""
    no_pauses = 2
    return bytes([no_pauses << 4 | lost_after // 4 - 1])


def info_3(cell, area, control, selection, access):
    message = bytes([RADIO, SI3]) + cell.to_bytes(2, "big") + area.pack() + control + cell_options() + selection.pack() + access.pack()
    return block(message)


def info_4(area, selection, access):
    return block(bytes([RADIO, SI4]) + area.pack() + selection.pack() + access.pack())


def info_5(neighbours):
    """Goes on the slow channel, as the next one: without a length of its own."""
    return bytes([RADIO, SI5]) + channel_list(neighbours)


def info_6(cell, area, permitted):
    return bytes([RADIO, SI6]) + cell.to_bytes(2, "big") + area.pack() + cell_options() + bytes([permitted])


# the common channel

def paging(*identities):
    """9.1.22; for nobody when there is none. It carries up to two."""
    first, *others = [identity.pack() for identity in identities] or [NOBODY]
    if len(others) > 1:
        raise ValueError("a block pages two phones at most")
    message = bytes([RADIO, PAGING_REQUEST_1, 0, len(first)]) + first
    for other in others:
        message += bytes([0x17, len(other)]) + other
    return block(message)


def request_reference(asked, frame):
    """10.5.2.30: which burst is answered, by its byte and its frame."""
    t1, t2, t3 = frame // 1326 % 32, frame % 26, frame % 51
    return bytes([asked, t1 << 3 | t3 >> 3, (t3 & 7) << 5 | t2])


def immediate_assignment(channel, asked, frame, advance=0):
    """9.1.18."""
    return block(bytes([RADIO, IMMEDIATE_ASSIGNMENT, 0]) + channel.pack() + request_reference(asked, frame) + bytes([advance, 0]))


def immediate_reject(asked, frame, seconds=10):
    """9.1.20: no channel is free. It names four bursts, here four times the same."""
    return block(bytes([RADIO, IMMEDIATE_REJECT, 0]) + (request_reference(asked, frame) + bytes([seconds])) * 4)


# for one phone: radio

def channel_release(cause=0):
    """9.1.7: 0 is a normal end."""
    return bytes([RADIO, CHANNEL_RELEASE, cause])


def cipher_command(algorithm):
    """9.1.9: start with A5/algorithm. The phone isn't asked for its serial number."""
    return bytes([RADIO, CIPHER_COMMAND, algorithm - 1 << 1 | 1])


def assignment_command(channel, power, mode=FULL_RATE_SPEECH):
    """9.1.2: go to another channel, a Dedicated, and what it is for. The cipher stays as it is."""
    return bytes([RADIO, ASSIGNMENT_COMMAND]) + channel.pack() + bytes([power, 0x63, mode])


# for one phone: mobility

def authentication_request(sequence, challenge):
    return bytes([MOBILITY, AUTHENTICATION_REQUEST, sequence]) + challenge


def identity_request(kind=IMSI):
    return bytes([MOBILITY, IDENTITY_REQUEST, kind])


def update_accept(area, identity=None):
    """24.008 9.2.13. With a new TMSI, which the phone acknowledges."""
    message = bytes([MOBILITY, UPDATE_ACCEPT]) + area.pack()
    if identity:
        packed = identity.pack()
        message += bytes([0x17, len(packed)]) + packed
    return message


def update_reject(cause):
    return bytes([MOBILITY, UPDATE_REJECT, cause])


def service_accept():
    return bytes([MOBILITY, SERVICE_ACCEPT])


def service_reject(cause):
    return bytes([MOBILITY, SERVICE_REJECT, cause])


def network_name(text):
    """24.008 10.5.3.5a, in the alphabet of short messages, without its tag."""
    letters = bytes(records.septets_of(text))
    packed = sum(letter << 7 * n for n, letter in enumerate(letters)).to_bytes((7 * len(letters) + 7) // 8, "little")
    spare = -7 * len(letters) % 8
    return bytes([len(packed) + 1, 0x80 | spare]) + packed


def information(full, short):
    """24.008 9.2.15a: what the network calls itself. Without the time, which
    would set the phone's clock."""
    return bytes([MOBILITY, INFORMATION, 0x43]) + network_name(full) + b"\x45" + network_name(short)


# what a phone sends

class Request(NamedTuple):
    """The first message of a connection."""
    kind: str                       # location, attach, periodic, detach, page or service
    identity: Identity
    sequence: int = 7               # the number of its key for the air, 7 for none
    area: bytes = b""               # where it was
    service: int = 0                # what it wants: 1 a call, 2 an emergency call, 4 a message, 8 a supplementary service


UPDATES = {0: "location", 1: "periodic", 2: "attach"}


def request_of(message):
    """The Request in a first message, or None."""
    protocol, kind = kind_of(message)
    try:
        if (protocol, kind) == (MOBILITY, UPDATE_REQUEST):
            where = UPDATES.get(message[2] & 3)
            identity = identity_of(message[10:10 + message[9]])
            return Request(where, identity, message[2] >> 4 & 7, bytes(message[3:8])) if where and identity else None
        if (protocol, kind) == (MOBILITY, DETACH):
            identity = identity_of(message[4:4 + message[3]])
            return Request("detach", identity) if identity else None
        if (protocol, kind) in ((MOBILITY, SERVICE_REQUEST), (RADIO, PAGING_RESPONSE)):
            marks = message[3]                  # the classmark's length
            at = 4 + marks
            identity = identity_of(message[at + 1:at + 1 + message[at]])
            if not identity:
                return None
            if protocol == RADIO:
                return Request("page", identity, message[2] & 7)
            return Request("service", identity, message[2] >> 4 & 7, service=message[2] & 15)
    except IndexError:
        pass
    return None


class Report(NamedTuple):
    """A measurement report: 44.018 10.5.2.20. Levels are in dB over -110 dBm."""
    level: int
    quality: int
    valid: bool
    neighbours: tuple       # (level, place in the list of channels, colours)


def report_of(message):
    if kind_of(message) != (RADIO, MEASUREMENT_REPORT) or len(message) < 18:
        return None
    bits = int.from_bytes(message[2:18], "big")

    def take(at, size):
        return bits >> 128 - at - size & (1 << size) - 1
    count = take(23, 3)
    neighbours = tuple((take(26 + 17 * n, 6), take(32 + 17 * n, 5), take(37 + 17 * n, 6)) for n in range(min(count, 6))) \
        if count != 7 else ()
    return Report(take(2, 6), take(17, 3), not take(9, 1), neighbours)
