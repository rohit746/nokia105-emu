"""A made-up memory card for the SD host controller (sdio.py): 4 GB, empty,
and what is written to it is gone when the phone starts again. It knows the
commands by which a phone starts a card, reads and writes, as the SD
Association's physical layer specification has them, and gives no answer to
others.

An answer is without its first byte, the command's number, and its last, a
checksum: 4 bytes, or 15 for what the card is (CID) and can do (CSD).
"""
SECTOR = 512
SECTORS = 4 << 30 >> 9
RELATIVE_ADDRESS = 0x1234
IDLE, READY, IDENTIFIED, STANDBY, SELECTED, SENDING, RECEIVING = range(7)      # states
VOLTAGES, HIGH_CAPACITY, POWERED_UP = 0x00ff8000, 1 << 30, 1 << 31
# maker, its two letters, five of the name, revision, serial number, month
CID = b"\0" + b"XX" + b"TESTC" + bytes([0x10, 0, 0, 0, 1, 0, 0x01])
# version 2: everything but the size, in units of 512 KB less one, is fixed
CSD = bytes([0x40, 0x0e, 0x00, 0x32, 0x5b, 0x59, 0x00, *((SECTORS >> 10) - 1).to_bytes(3, "big"),
             0x7f, 0x80, 0x0a, 0x40, 0x00])
NORMAL, FAST = 0, 1         # speeds: 25 and 50 MHz


class TestCard:
    def __init__(self):
        self.sectors = {}           # number -> what was written
        self.commands = []          # the numbers of those that came
        self.reset()

    def reset(self):
        self.state = IDLE
        self.application = False    # the next command is one of the second set
        self.asked = 0              # how often the phone asked whether it is ready
        self.place = 0              # the next byte to read or write
        self.answering = None       # data that comes instead of the sectors

    def command(self, number, argument):
        self.commands.append(number)
        application, self.application = self.application, False
        if number == 0:
            self.reset()
            return None
        if application:
            return {41: self.ready, 6: self.width}.get(number, self.unknown)(argument)
        if number in (55, 9, 13, 7) and argument >> 16 != (0 if self.state < STANDBY else RELATIVE_ADDRESS):
            return None             # for another card
        return {8: self.voltage, 55: self.second_set, 2: self.identify, 3: self.address, 9: self.abilities,
                7: self.select, 13: self.status, 16: self.block_length, 6: self.switch, 12: self.stop,
                17: self.read_from, 18: self.read_from, 24: self.write_to, 25: self.write_to,
                }.get(number, self.unknown)(argument)

    def unknown(self, argument):
        return None

    def status(self, argument=0):
        """The state, bit 8 for a card that can take data and bit 5 after CMD55."""
        return (self.state << 9 | 1 << 8 | self.application << 5).to_bytes(4, "big")

    def voltage(self, argument):
        return (argument & 0xfff).to_bytes(4, "big")

    def second_set(self, argument):
        self.application = True
        return self.status()

    def ready(self, argument):
        """Not at the first time, as a card takes a while to start."""
        self.asked += 1
        if not argument & VOLTAGES or not argument & HIGH_CAPACITY or self.asked < 2:
            return VOLTAGES.to_bytes(4, "big")
        self.state = READY
        return (POWERED_UP | HIGH_CAPACITY | VOLTAGES).to_bytes(4, "big")

    def identify(self, argument):
        if self.state != READY:
            return None
        self.state = IDENTIFIED
        return CID

    def address(self, argument):
        if self.state != IDENTIFIED:
            return None
        answer = RELATIVE_ADDRESS << 16 | int.from_bytes(self.status(), "big")
        self.state = STANDBY
        return answer.to_bytes(4, "big")

    def abilities(self, argument):
        return CSD if self.state == STANDBY else None

    def select(self, argument):
        answer = self.status()
        self.state = SELECTED
        return answer

    def when_selected(self):
        return self.status() if self.state == SELECTED else None

    def width(self, argument):
        return self.when_selected()

    def block_length(self, argument):
        return self.when_selected()

    def switch(self, argument):
        """The 64 bytes about the functions of the card: it has the two speeds.
        Asked with 0xf for a speed, it keeps the one it has."""
        answer = self.when_selected()
        if answer:
            speed = argument & 0xf
            data = bytearray(64)
            data[12:14] = (1 << NORMAL | 1 << FAST).to_bytes(2, "big")
            data[16] = speed if speed in (NORMAL, FAST) else NORMAL if speed == 0xf else 0xf
            self.answering = bytes(data)
        return answer

    def read_from(self, argument):
        return self.start(argument, SENDING)

    def write_to(self, argument):
        return self.start(argument, RECEIVING)

    def start(self, sector, state):
        answer = self.when_selected()
        if answer and sector >= SECTORS:
            return None
        if answer:
            self.place, self.state, self.answering = sector * SECTOR, state, None
        self.many = self.commands[-1] in (18, 25)
        return answer

    def stop(self, argument):
        answer = self.status()
        if self.state in (SENDING, RECEIVING):
            self.state = SELECTED
        return answer

    # data

    def read(self, length):
        if self.answering is not None:
            data, self.answering = self.answering[:length], self.answering[length:] or None
            return data.ljust(length, b"\0")
        data = b"".join(self.sectors.get(self.place // SECTOR + n, bytes(SECTOR)) for n in range(length // SECTOR))
        self.passed(length)
        return data

    def write(self, data):
        for n in range(0, len(data), SECTOR):
            self.sectors[(self.place + n) // SECTOR] = bytes(data[n:n + SECTOR])
        self.passed(len(data))

    def passed(self, length):
        self.place += length
        if not self.many:
            self.state = SELECTED
