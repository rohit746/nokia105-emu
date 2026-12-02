"""Blocks whose purpose is unknown, or known but not emulated: they only
answer the ready/done bits the firmware waits for."""


class Stubs:
    def __init__(self, machine):
        self.m = machine

    def reg(self, addr):
        return self.m.regs.get(addr, 0)

    def registers(self):
        return {
            # a hardware state machine (flash 0x1f720): setting bit 25 of
            # 0x8b000274 must bring bits 10-14 of 0x8b000278 to 7, clearing
            # it brings them to 0; timeouts raise errors 0xeaea0002 and
            # 0xeaea0001
            0x8b000278: lambda: (self.reg(0x8b000278) & ~(0x1f << 10)) | (
                7 << 10 if self.reg(0x8b000274) & 1 << 25 else 0),
            # unidentified block at 0x88002000, perhaps the radio baseband
            # ADC used for power-up calibration: started through 0x88002134,
            # it signals done in 0x880020e0 (bit 28 for the 0x30 mode, kern
            # 0x40184ae, result byte in 0x880020d0; bit 24 for the 0x100
            # mode, kern 0x40188dc, 12-bit result in bits 0-11). Results are
            # left at 0.
            0x880020e0: lambda: self.reg(0x880020e0) | 1 << 28 | 1 << 24,
            # same block, kern 0x40191fc: waits for bit 0 of 0x88002038
            # after a start
            0x88002038: lambda: self.reg(0x88002038) | 1,
            # same block, kern 0x401925c: waits for bit 16 of 0x880020cc,
            # then reads signed 16-bit pairs (I/Q offsets?) from 0x880020d8
            # and 0x880020dc (left 0)
            0x880020cc: lambda: self.reg(0x880020cc) | 1 << 16,
            # unidentified block at 0x20700000: kern 0x40803e4..0x408043c
            # set command bits 24-26 of +0x2c and wait for the hardware to
            # clear them; kern 0x4080242 sets bit 0 (enable) and waits for
            # bit 1 (ready)
            0x2070002c: lambda: (self.reg(0x2070002c) & ~0x07000002) | (self.reg(0x2070002c) & 1) << 1,
        }, {}
