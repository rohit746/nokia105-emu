"""ADI: the bus to the analog/PMIC die, and the analog registers that belong
to no other device model (chip ID, 32 kHz calibration, codec, ADC).

Protocol from fpdoom's syscode.c: writes go straight to 0x82001xxx and wait
on FIFO_STS; reads write the offset to RD_CMD and poll RD_DATA until bit 31
clears, getting the offset back in the high half and the register value in
the low half.

ADC on the PMIC (flash 0x17a64 adc_read): channel in 0x82001304 bits 0-4
(scale in bits 5-6), done flag 0x8200135c bit 0, 12-bit result in
0x8200134c. Conversions finish instantly. Results are keyed by the channel
register's low 7 bits (channel in bits 0-4, bit 5 set by adc_read's scale
argument 0, bit 6 always set as observed), falling back to the channel
number alone.
  0x62 (channel 2): battery voltage read 7 times by the boot check at flash
    0x1bf1a; with this emulator's (default) calibration the firmware
    computes mV = 690 + 1.25 * raw, measured at raw 0x400/0x800/0xc00.
    Channels 2 and 3 (the charger voltage) come from battery.Battery unless
    --adc sets them.
  0x60 (channel 0): read 12 times by the charge manager's periodic check
    (flash 0x1b18e/0x1bece) and converted to a value that falls as raw rises
    (0x20 -> 1166, 0x100 -> 1070, 0x400 -> 1023, 0x800 -> 1001; raw 0 is
    special and gives 723). The check at flash 0x1b636 accepts 985..1058;
    at either end it shows one of two messages (0x400003f0 high, 0x400003f1
    low) and powers off 3 s later. The two-sided limit suggests battery
    temperature (NTC) rather than voltage; that reading is inferred. Values
    measured by running the firmware's conversion.
"""
import battery

FIFO_STS = 0x82000004
RD_CMD = 0x82000008
RD_DATA = 0x8200000c
ANA_BASE = 0x82001000
FIFO_EMPTY = 1 << 21

# Analog (PMIC) registers, read through the ADI.
KNOWN_REGS = {
    0x82001400: 0xa000,   # ANA_CHIP_ID_LOW  (fpdoom; SC1161 on a TA-1575)
    0x82001404: 0x1161,   # ANA_CHIP_ID_HIGH
    # RTC spare register: high byte 0xbb marks the RTC as having kept time
    # (flash 0x1727c); otherwise boot resets the clock to 2023-01-01 (kern
    # 0x4004d6a). Nothing in a boot writes it, so it is taken to be kept
    # in the battery-backed domain from an earlier run.
    0x820011d0: 0xbb00,
}

# 0x82001080..0x820010a8 calibrates the 32.768 kHz clock (inferred from
# 0x17e0a): 0x17bf6 programs N into 0x82001088:0x82001084 and starts it,
# 0x17c4c waits for bit 0 of 0x820010a8 and reads 0x82001090:0x8200108c,
# and 0x17c90 divides 6.5 MHz-scaled constants by that result. Reading it
# as 6.5 MHz ticks over N + 1 slow cycles, a perfect crystal gives
# (N + 1) * 6500000 / 32768.
CAL_N_LO, CAL_N_HI, CAL_LO, CAL_HI = 0x82001084, 0x82001088, 0x8200108c, 0x82001090
CAL_BUSY, CAL_DONE = 0x82001094, 0x820010a8

# audio codec (0x82001380..): the power-on sequence (kern 0x402b476) writes
# 0x6006 then 0xe006 to +0x54 and sleeps 10 ms at a time until bits 12 and
# 10 are set (taken as calibration done); started by bit 15. A second
# sequence (kern 0x402b538, first used by the alarm) sets bits 8, 5 and 7
# and polls, with no timeout, for bits 4 and 3.
CODEC = 0x820013d4

ADC_CHANNEL, ADC_RESULT, ADC_DONE = 0x82001304, 0x8200134c, 0x8200135c
ADC_BATTERY_TEMP = 0x60
BATTERY_TEMP_RAW = 0x400

# power-control write protect: 0x10dd0 writes the key and waits for exactly
# 0x8000 (bit 15 = unlocked), as on other Spreadtrum PMICs
PWR_PROTECT, PWR_KEY = 0x82001588, 0x6e7f


def codec_status(value):
    if value & 1 << 15:
        value |= 1 << 12 | 1 << 10
    if value & 0x1a0 == 0x1a0:
        value |= 1 << 4 | 1 << 3
    return value


class Adi:
    def __init__(self, machine, adc_overrides):
        self.m = machine
        self.adc_overrides = adc_overrides      # --adc: channel or register value -> raw
        self.m.regs.update(KNOWN_REGS)
        # analog register -> reader; other devices on the die add theirs
        # (their analog_reads())
        self.readers = {
            CAL_DONE: lambda: self.reg(CAL_DONE) | 1,
            CAL_LO: lambda: self.cal_ticks() & 0xffff,
            CAL_HI: lambda: self.cal_ticks() >> 16,
            # 0x17d56 writes 1 and waits for bit 0 to self-clear (busy)
            CAL_BUSY: lambda: self.reg(CAL_BUSY) & ~1,
            CODEC: lambda: codec_status(self.reg(CODEC)),
            ADC_DONE: lambda: self.reg(ADC_DONE) | 1,
            ADC_RESULT: self.adc_result,
            PWR_PROTECT: lambda: 0x8000 if self.reg(PWR_PROTECT) == PWR_KEY else 0,
        }

    def registers(self):
        return {FIFO_STS: lambda: FIFO_EMPTY, RD_DATA: self.read_data}, {}

    def reg(self, addr):
        return self.m.regs.get(addr, 0)

    def read_data(self):
        offset = self.reg(RD_CMD) & 0xfff
        addr = ANA_BASE + offset
        reader = self.readers.get(addr)
        value = reader() if reader else self.reg(addr)
        return offset << 16 | (value & 0xffff)

    def cal_ticks(self):
        n = (self.reg(CAL_N_HI) & 0xff) << 16 | (self.reg(CAL_N_LO) & 0xffff)
        return (n + 1) * 6_500_000 // 32768

    def adc_result(self):
        reg = self.reg(ADC_CHANNEL) & 0x7f
        channel = reg & 0x1f
        overrides = self.adc_overrides
        if reg in overrides or channel in overrides:
            raw = overrides.get(reg, overrides.get(channel))
        elif channel in (battery.ADC_VBAT, battery.ADC_VCHG):
            raw = self.m.battery.adc(channel)
        else:
            raw = 0
        return raw & 0xfff
