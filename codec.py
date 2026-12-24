"""What the voice-band codec (0x82003000) does with the samples in its DAC FIFOs
before they are heard, and its vibration. audio.py has the FIFOs themselves.

  +0x44  digital gain, 7 bits a DAC and an enable bit: DAC 0 in bits 0-7, DAC 1 in 8-15
  +0x48  bit 10 the filters are on, bit 9 clears what they remember, bit 11 the level
         control is on; bits 0-8 are a setting of the filters, of unknown meaning
  +0x4c..+0x74   settings of the level control
  +0x78, +0x7c   side tone, from the microphone
  +0x88  bit 8 the vibration is on; +0x8c..+0xac its tone
  +0x100..+0x1a8 the filters, 6 times 7 registers and a last gain

The filters are a gain and a biquad, six times in a row, and a gain after the last:
0x0403d248 writes the numbers of a biquad, 0x0403d2d0 a gain. 0x1000 is a gain of 1
and 0x4000 a coefficient of 1, as the design has them for a filter that does nothing
(0x080ef574). For the samples x and the results y a biquad is
  y[n] = (r4 x[n] + rc x[n-1] + r14 x[n-2] + r10 y[n-1] + r18 y[n-2]) / r8
where r4 is the register 4 after its gain's: 0x080caf60 hands on the last two with
their signs turned, and with these all filters are stable. With the filters off, the
gains don't count either: 0x08234f90 sets them to 0 for a sound without filters.

The digital gain goes from 0 to 0x78 (0x0403d450). It is taken as +18 dB at 0 and
0.75 dB less for each step (inferred): the design's other gains go from +18.0 to
-72.0 dB, which is 120 such steps, and Linux's driver for this codec has 0x18 as the
value of a codec that changes nothing, which would be 0 dB.

What is left out: the level control, whose numbers no code explains; how the hardware
rounds, between the filters; and the vibration's tone. No control of a motor was found:
the codec makes a low tone, for the loudspeaker (inferred). The first four numbers are
-sin and cos of its step per sample, in 32 bits each (0x0407f7f0 has them for 175 Hz at
44.1 kHz and for 180 Hz at 48 kHz), but how strong it is, isn't known. The emulator says
when it is on.
"""

BASE = 0x82003000
GAINS, CONTROL, VIBRATION = BASE + 0x44, BASE + 0x48, BASE + 0x88
FILTERS_CLEAR, FILTERS_ON, VIBRATION_ON = 1 << 9, 1 << 10, 1 << 8
FILTERS, STAGE, STAGES = BASE + 0x100, 0x1c, 6
FILTER_REGISTERS = range(FILTERS, FILTERS + STAGE * STAGES + 4, 4)
GAIN_ONE, ONE = 0x1000, 0x4000
GAIN_ON, GAIN_MASK, GAIN_ZERO_DB, GAIN_STEP_DB = 1 << 7, 0x7f, 0x18, 0.75
CHANNELS = 2


def signed(value):
    value &= 0xffff
    return value - 0x10000 if value & 0x8000 else value


class Codec:
    def __init__(self, machine, log=print):
        self.m = machine
        self.log = log
        self.stale = True       # the settings below are older than the registers
        self.stages = []        # (gain, coefficients or None for a biquad that does nothing), by stage
        self.last = [1.0] * CHANNELS    # what the filters' result is multiplied with
        self.vibrates = False
        self.clear()

    def registers(self):
        writes = dict.fromkeys((GAINS, *FILTER_REGISTERS), self.on_setting)
        writes[CONTROL] = self.on_control
        writes[VIBRATION] = self.on_vibration
        return {}, writes

    def reg(self, addr):
        return self.m.regs.get(addr, 0)

    def clear(self):
        """Forget x[n-1], x[n-2], y[n-1] and y[n-2] of every channel and stage."""
        self.memory = [[[0.0] * 4 for _ in range(STAGES)] for _ in range(CHANNELS)]

    def on_setting(self, value):
        self.stale = True

    def on_control(self, value):
        self.stale = True
        if value & FILTERS_CLEAR:
            self.clear()

    def on_vibration(self, value):
        on = bool(value & VIBRATION_ON)
        if on != self.vibrates:
            self.vibrates = on
            self.log(f"vibration {'on' if on else 'off'}")

    def load(self):
        """Take the settings from the registers."""
        self.stale = False
        self.last = [self.digital_gain(ch) for ch in range(CHANNELS)]
        self.stages = []
        if not self.reg(CONTROL) & FILTERS_ON:
            return
        for base in range(FILTERS, FILTERS + STAGE * STAGES, STAGE):
            gain = signed(self.reg(base)) / GAIN_ONE
            b0, a0, b1, a1, b2, a2 = (signed(self.reg(base + offset)) for offset in range(4, STAGE, 4))
            flat = b0 == a0 and not (b1 or b2 or a1 or a2)
            self.stages.append((gain, None if flat else [v / (a0 or ONE) for v in (b0, b1, b2, a1, a2)]))
        after = signed(self.reg(FILTERS + STAGE * STAGES)) / GAIN_ONE
        self.last = [gain * after for gain in self.last]

    def digital_gain(self, ch):
        value = self.reg(GAINS) >> 8 * ch
        if not value & GAIN_ON:
            return 1.0
        return 10 ** ((GAIN_ZERO_DB - (value & GAIN_MASK)) * GAIN_STEP_DB / 20)

    def play(self, ch, samples):
        """What DAC ch gets for these samples."""
        if self.stale:
            self.load()
        memory = self.memory[ch]
        if not any(samples) and all(abs(v) < 0.5 for stage in memory for v in stage):
            for stage in memory:
                stage[:] = [0.0] * 4        # it has died away
            return samples
        if not self.stages and self.last[ch] == 1:
            return samples
        for (gain, numbers), stage in zip(self.stages, memory):
            if gain != 1:
                samples = [gain * v for v in samples]
            if numbers is None:
                continue
            b0, b1, b2, a1, a2 = numbers
            x1, x2, y1, y2 = stage
            out = []
            for x in samples:
                y = b0 * x + b1 * x1 + b2 * x2 + a1 * y1 + a2 * y2
                x2, x1, y2, y1 = x1, x, y1, y
                out.append(y)
            stage[:] = x1, x2, y1, y2
            samples = out
        last = self.last[ch]
        return [max(-0x8000, min(0x7fff, round(last * v))) for v in samples]
