"""The PSRAM's mode registers, and the bit of its controller (0x20000000) that
shows them.

Bit 0 of 0x20000084 is 1 while the CPU works with the memory. While it is 0, the
bytes at the start of the PSRAM are the chip's mode registers instead: the first
boot stage (0x00002eac) clears it, reads the chip's maker from bits 0 to 4 of byte 1,
and bit 5 of byte 1 and bits 0 to 2 of byte 2 for a note, sets it, and does the same
to write byte 0, and 4 and 6 for one maker. AP Memory's public datasheets for octal
PSRAMs have the same registers in the same places, with 0xd for the maker.

The stage has timings for two makers, 6 and 0xd (the table at 0x00004b40), and
nothing in the firmware says which one this phone has. The mode registers here
are 0, a maker that it doesn't know: MAKER is for tools/boot.py, whose cases show what
it does with each of the two. The other registers of the controller are plain
storage (registers/psram.csv).
"""
CONTROL = 0x20000084
MEMORY = 1 << 0             # of CONTROL: 0 shows the mode registers
PSRAM = 0x04000000
COUNT = 8                   # the bytes that the first stage can reach
MAKER = 1                   # the mode register whose bits 0 to 4 are the maker


class Psram:
    def __init__(self, machine):
        self.m = machine
        self.mode = bytes(COUNT)
        self.hidden = None      # what the memory holds behind the mode registers

    def registers(self):
        return {}, {CONTROL: self.on_control}

    def set_maker(self, maker):
        self.mode = self.mode[:MAKER] + bytes([maker]) + self.mode[MAKER + 1:]

    def on_control(self, value):
        shown = not value & MEMORY
        if shown == (self.hidden is not None):
            return
        if shown:
            self.hidden = bytes(self.m.uc.mem_read(PSRAM, COUNT))
            self.m.uc.mem_write(PSRAM, self.mode)
        else:
            self.mode = bytes(self.m.uc.mem_read(PSRAM, COUNT))
            self.m.uc.mem_write(PSRAM, self.hidden)
            self.hidden = None
