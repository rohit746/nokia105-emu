"""A small test card for the SIM interface (sim.py): it answers a reset, and
commands in the protocol T=0 of ISO 7816-3, one byte at a time. Everything in
it is made up. It has one directory, the master file 3F00, whose status says
that nothing is in it; it answers other files as not there and other commands
as unknown, so the phone finds no subscriber on it.

T=0: the phone sends 5 bytes: class, instruction, P1, P2, length. The card
sends the instruction back and gets, or gives, that many bytes of data, and
ends with two bytes of status. Or it sends the status at once.
"""

SELECT, STATUS, GET_RESPONSE = 0xa4, 0xf2, 0xc0
TAKES_DATA = {SELECT}
FAST = 0x94             # 512 periods for 8 bits: ISO 7816-3, TA1
MASTER_FILE = b"\x3f\x00"
# TS: direct convention; T0: no interface bytes, so 372 clocks a bit stay, and 4
# bytes that say what the card is
ANSWER_TO_RESET = b"\x3b\x04TEST"
# the status of a directory, GSM 11.11 9.2.1: 0 bytes free, file 3F00, a master
# file, 9 more bytes: a clock that may stop, no directories, no files, no PINs
MASTER_FILE_STATUS = bytes([0, 0, 0, 0, *MASTER_FILE, 1, 0, 0, 0, 0, 0, 9, 1, 0, 0, 0, 0, 0, 0, 0, 0])


class TestCard:
    def __init__(self, inverse=False, fast=False):
        self.inverse = inverse
        self.fast = fast            # it offers a faster rate, and the phone may ask for it first
        self.asked = None
        self.commands = []          # those that came: (header, data)
        self.resets = 0
        self.header, self.data = b"", None
        self.response = b""

    def reset(self):
        self.resets += 1
        self.header, self.data, self.response = b"", None, b""
        answer = b"\x3f" + ANSWER_TO_RESET[1:] if self.inverse else ANSWER_TO_RESET
        self.asked = b""
        return answer if not self.fast else answer[:1] + bytes([answer[1] | 0x10, FAST]) + answer[2:]

    def receive(self, byte):
        if self.fast and self.asked is not None and (self.asked or byte == 0xff):
            self.asked += bytes([byte])     # FF, what, the rate and a sum: the same back is a yes
            if len(self.asked) < 4:
                return b""
            asked, self.asked = self.asked, None
            return asked
        if self.data is None:
            self.header += bytes([byte])
            if len(self.header) < 5:
                return b""
            if self.header[1] in TAKES_DATA and self.header[4]:
                self.data = b""
                return self.header[1:2]
        else:
            self.data += bytes([byte])
            if len(self.data) < self.header[4]:
                return b""
        header, data = self.header, self.data or b""
        self.header, self.data = b"", None
        self.commands.append((header, data))
        return self.answer(header, data)

    def answer(self, header, data):
        instruction, length = header[1], header[4]
        if instruction == SELECT:
            if data != MASTER_FILE:
                return b"\x94\x04"              # no such file
            self.response = MASTER_FILE_STATUS
            return bytes([0x9f, len(self.response)])
        if instruction == STATUS:
            self.response = MASTER_FILE_STATUS
        if instruction in (STATUS, GET_RESPONSE) and length <= len(self.response):
            return bytes([instruction]) + self.response[:length] + b"\x90\x00"
        if instruction in (STATUS, GET_RESPONSE):
            return bytes([0x67, len(self.response)])    # wrong length
        return b"\x6d\x00"                      # no such instruction
