"""The FM tuner (0x88002000), its analogue part behind 0x8d000000, and a few made-up
stations. docs/HARDWARE.md, "FM tuner", has the evidence for each; the registers that
need no model are in registers/fm.csv.

  +0x00 control: bit 13 resets the block, bit 19 searches upwards
  +0x04 bit 31 runs: tunes or searches, then plays
  +0x0c where to: the frequency in kHz, bits 0-16
  +0x18 what running does: 2 tunes, 1 searches
  +0x1c the band's lower end in kHz; +0x20 the upper one, bits 0-16, and the distance of
        the channels in kHz, bits 24-31
  +0x30 bit 0 lets it interrupt, +0x34 bit 0 clears that, +0x38 bit 0 it is done (line 44)
  +0xac how many channels it looked at     +0xb0 strength, bits 0-7; bit 16 found no station
  +0xb8 the frequency, in kHz              +0xbc how far off that the station is
  +0xc0 the input's power in dBm, 9 bits with a sign
  +0x170 bit 21 is silence
  Calibration: +0x130 and +0x134 start two kinds of measurement and bit 31 of +0x12c a
  third; the results are in +0xcc, +0xd0, +0xd8, +0xdc and +0xe0

0x8d000000 is a word for all registers of the analogue part: the number in bits 16-30
and 16 bits to write, or bit 31 to have the register read there next.

The headset's cord is the antenna. How strong the stations are, how long a channel takes
and what the measurements give isn't known from a phone: all of that is made up.
"""
import math
from typing import NamedTuple

BASE, ANALOG = 0x88002000, 0x8d000000
(CONTROL, RUN, CHANNEL, MODE, BAND, SPACE, INT_ON, INT_CLEAR, INT, SEARCHED, STRENGTH, FREQUENCY, OFFSET, POWER,
 IMAGE_DONE, FILTER_RESULT, TONE, IMAGE, GAIN_RESULT, IMAGE_START, FILTER, MEASURE, SOUND) = (BASE + off for off in (
     0x00, 0x04, 0x0c, 0x18, 0x1c, 0x20, 0x30, 0x34, 0x38, 0xac, 0xb0, 0xb8, 0xbc, 0xc0,
     0xcc, 0xd0, 0xd8, 0xdc, 0xe0, 0x12c, 0x130, 0x134, 0x170))
RESET, UP = 1 << 13, 1 << 19                # of CONTROL
RUNS, SEARCH, KHZ, NOTHING, SILENT = 1 << 31, 1, 0x1ffff, 1 << 16, 1 << 21
IRQ_LINE = 44
ANALOG_READ = 1 << 31
GAIN, FILTER_SETTING, SUPPLY = 0x10, 0x1e, 0x44     # analogue registers
CLOCK, CLOCK_ON = 0x8b0000a8, 1 << 29       # of the tuner
RESET_APB = 1 << 23                         # bit of 0x8b000068 (syscon.py)

CHANNEL_MS = 4                              # to go on to the next channel; nothing for the first
SOUND_MS = 10                               # how often it hands on what it plays
LOUDNESS = 8000
WEAKEST_DBM = -80                           # of a station: the firmware's own limit (0x04018064)
NOISE_DBM, FAR_OFF = -107, 4000             # where there is none
CORD_DB = 30                                # what is lost without the headset's cord
# what the calibration measures: made up so that its searches have something to find
FILTER_REFERENCE, FILTER_STEP, FILTER_RIGHT = 200, 8, 0x24
GAIN_RIGHT = 5.5, -3.5                      # of the two paths
GAIN_LOW, GAIN_HIGH = 1, 0xfff
TONE_LEVEL = 0x2000


class Station(NamedTuple):
    khz: int
    dbm: int
    tone: int           # what it plays, in Hz


STATIONS = Station(89100, -62, 330), Station(93000, -48, 440), Station(98500, -71, 554), Station(105300, -55, 659)


class Tuner:
    def __init__(self, machine, log=lambda line: None):
        self.m = machine
        self.log = log
        self.analog, self.selected = {}, 0
        self.event = None                       # the next one: a search ends, or sound
        self.played = 0                         # samples of the tone
        self.band = 0, 0, 0
        self.stop()

    def reg(self, addr):
        return self.m.regs.get(addr, 0)

    def registers(self):
        reads = {INT: lambda: int(self.done), INT_CLEAR: lambda: 0,
                 SEARCHED: lambda: self.searched, STRENGTH: self.strength, FREQUENCY: lambda: self.khz,
                 OFFSET: lambda: 0 if self.station else FAR_OFF, POWER: lambda: self.dbm() & 0x1ff,
                 IMAGE_DONE: lambda: self.reg(IMAGE_START) >> 31 << 16,
                 TONE: lambda: TONE_LEVEL, IMAGE: lambda: 0,
                 FILTER_RESULT: self.filter_result, GAIN_RESULT: self.gain_result,
                 ANALOG: lambda: self.analog.get(self.selected, 0)}
        writes = {CONTROL: self.on_control, RUN: self.on_run, BAND: self.on_band, SPACE: self.on_band,
                  INT_ON: lambda value: self.update_line(), INT_CLEAR: self.on_clear, ANALOG: self.on_analog}
        return reads, writes

    # power and reset

    def stop(self):
        """Nothing tuned, nothing found."""
        self.cancel()
        self.running = self.done = False
        self.khz, self.searched = 0, 0
        self.said = None                        # the frequency that the log had last

    def cancel(self):
        if self.event:
            self.m.cancel(self.event)
        self.event = None

    def after(self, ms, callback):
        self.event = self.m.schedule(ms * self.m.blocks_per_ms, callback)

    def reset(self):
        self.stop()
        for addr in (RUN, CHANNEL, MODE, BAND, SPACE, INT_ON, IMAGE_START, FILTER, MEASURE, SOUND):
            self.m.regs[addr] = 0
        self.on_band(0)
        self.update_line()

    def on_control(self, value):
        if value & RESET:
            self.reset()

    def on_analog(self, value):
        self.selected = value >> 16 & 0x7fff
        if not value & ANALOG_READ:
            self.analog[self.selected] = value & 0xffff

    # tuning and searching

    def on_band(self, value):
        """Where it searches: the first and last channel and how far they are apart, in kHz."""
        self.band = self.reg(BAND) & KHZ, self.reg(SPACE) & KHZ, self.reg(SPACE) >> 24

    def on_run(self, value):
        runs = bool(value & RUNS)
        if runs == self.running:
            return
        self.running = runs
        self.cancel()
        if runs:
            khz, looked_at = self.find()
            self.after((looked_at - 1) * CHANNEL_MS, lambda: self.found(khz, looked_at))

    @property
    def station(self):
        """The one it is tuned to, if it hears it now."""
        return self.heard(self.khz)

    def find(self):
        """Where it ends up, and how many channels it looks at for that."""
        khz = self.reg(CHANNEL) & KHZ
        if self.reg(MODE) != SEARCH:
            return khz, 1
        first, last, space = self.band
        if not (space and first <= last):
            self.m.unmodelled(f"FM tuner: a search from {first} to {last} kHz in steps of {space}")
            return khz, 1
        channels = (last - first) // space + 1
        up = bool(self.reg(CONTROL) & UP)
        for looked_at in range(1, channels + 1):
            if not first <= khz <= last:
                khz = first if up else last         # on at the other end
            if self.heard(khz):
                return khz, looked_at
            before, khz = khz, khz + (space if up else -space)
        return before, channels

    def heard(self, khz):
        """The station at a frequency, as strong as it comes in, if it is strong enough."""
        loss = 0 if self.m.eic.headset else CORD_DB
        return next((station._replace(dbm=station.dbm - loss) for station in STATIONS
                     if station.khz == khz and station.dbm - loss >= WEAKEST_DBM), None)

    def found(self, khz, looked_at):
        self.khz, self.searched, self.done = khz, looked_at, True
        self.update_line()
        self.play()

    def on_clear(self, value):
        if value & 1:
            self.done = False
            self.update_line()

    def update_line(self):
        self.m.intc.set_line(IRQ_LINE, self.done and self.reg(INT_ON) & 1)

    def dbm(self):
        station = self.station
        return station.dbm if station else NOISE_DBM

    def strength(self):
        return self.dbm() - NOISE_DBM or NOTHING

    # sound

    def play(self):
        """The codec gets the station's tone, as long as the tuner runs and has power."""
        if not self.reg(CLOCK) & CLOCK_ON or not self.analog.get(SUPPLY, 0) >> 12:
            self.event = None
            return
        self.after(SOUND_MS, self.play)
        if (self.station and not self.reg(SOUND) & SILENT and self.m.vbc.play_radio(self.wave)
                and self.said != self.khz):
            self.said = self.khz
            self.log(f"radio plays {self.khz / 1000:.1f} MHz")

    def wave(self, count, rate):
        """The next samples of the tone."""
        step = 2 * math.pi * self.station.tone / rate
        first, self.played = self.played, self.played + count
        return [round(LOUDNESS * math.sin(step * n)) for n in range(first, self.played)]

    # calibration

    def filter_result(self):
        """Falls with the setting; the driver looks for the one that gives 8 less than
        a first measurement with another number in +0x130 (0x04018618)."""
        if self.reg(FILTER) >> 8 & 0xff:
            return FILTER_REFERENCE
        return FILTER_REFERENCE - FILTER_STEP + FILTER_RIGHT - (self.analog.get(FILTER_SETTING, 0) >> 2 & 0x3f)

    def gain_result(self):
        """What each path gives for its setting, and which measurements are done. The
        driver looks for where a path goes from under to over 0x800 (0x04018894)."""
        control = self.reg(MEASURE)
        if not control & 1:
            return 0
        result = 0
        for path, right in enumerate(GAIN_RIGHT):
            setting = self.analog.get(GAIN, 0) >> (9, 2)[path]
            offset = -(setting & 0x3f) if setting & 0x40 else setting & 0x3f
            result |= (GAIN_HIGH if offset > right else GAIN_LOW) << 12 * path
        return result | (1 << 24 if control & 0x100 else 0) | (1 << 28 if control & 0x30 else 0)
