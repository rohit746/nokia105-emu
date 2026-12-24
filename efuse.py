"""The fuses (eFuse, 0x82002000): 16 blocks of one 32-bit word each, burnt in
the factory.

  +0x00 the word that the last read command got
  +0x04 the word to burn
  +0x08 the block, in bits 0 to 3 for the one and 16 to 19 for the other of the
        two directions: the driver always writes the same to both (flash 0x21692)
  +0x0c a command: bit 0 burns, bit 1 reads (flash 0x216a4)
  +0x10 power, bits 28, 29 and 31 (flash 0x214b0), and a bit for each block that
        lets it be burnt (0x2137c): plain storage (registers/efuse.csv)
  +0x14 status: bit 0 a burn goes on, bit 1 a read (flash 0x2154c)
The drivers of all stages select a block, start a read, wait 3 ms at most for
bit 1 of the status to go and take the word (flash 0x215c6, 0x2844 and
bootrom:0x25ba). A read takes no time here. Nothing burns a fuse: the emulator
only says so in its log.

The ADC calibration is built from the fuses (kern 0x4015728): the battery scale
from block 5 bits 28-21 and 20-13 (flash 0x1df08: 0 gives 1.25 mV per step, 690
mV at raw 0), and the small scale, used for the charger voltage, from block 5
bits 12-5 and block 6 bits 29-22 (flash 0x1df66), which must be at least 46 or
the small scale stays uncalibrated and every reading converts to 0 mV. The words
here are made up, to go with battery.py; all the others are 0.
"""
EFUSE_BASE = 0x82002000
DATA, BLOCK, COMMAND, STATUS = EFUSE_BASE, EFUSE_BASE + 0x08, EFUSE_BASE + 0x0c, EFUSE_BASE + 0x14
BURN, READ = 1 << 0, 1 << 1
# small scale: raw = (field + 690) * 4 at 1000 mV, (field - 46) * 4 at 100 mV
SMALL_RAW_1000, SMALL_RAW_100 = 3276, 328
WORDS = {
    5: (SMALL_RAW_100 // 4 + 46) << 5,
    6: (SMALL_RAW_1000 // 4 - 690) << 22,
}


class Efuse:
    def __init__(self, machine):
        self.m = machine
        self.words = dict(WORDS)    # block -> its word, where it isn't 0
        self.data = 0

    def registers(self):
        return {DATA: lambda: self.data, STATUS: lambda: 0}, {COMMAND: self.on_command}

    def on_command(self, value):
        # a command is over at once, so nothing of it is left to read
        self.m.regs[COMMAND] = 0
        block = self.m.regs.get(BLOCK, 0) & 0xf
        if value & READ:
            self.data = self.words.get(block, 0)
        if value & BURN:
            self.m.unmodelled(f"burning fuse block {block}")
