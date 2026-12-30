"""Speech on its way through a call: the full rate codec, and the sound files at
both ends. It is made up as the network is, and nothing leaves the emulator.

  Coder, Decoder  20 ms of speech, 160 samples at 8 kHz, as the 33 bytes of a frame and back (fullrate.c, by
                  3GPP TS 06.10)
  Phone           the phone's end of a call, for the DSP's model (dsp.py)
  Voice           what somebody says: a tone, a WAV file, or nothing
  Recording       what somebody hears, as a WAV file
"""
import collections
import ctypes
import math
import sys
import wave
from array import array
from pathlib import Path

LIB = Path(__file__).resolve().parent / ("libfullrate.dylib" if sys.platform == "darwin" else "libfullrate.so")
RATE, SAMPLES, BYTES = 8000, 160, 33
SILENCE = array("h", bytes(2 * SAMPLES))
WAITING = 4                     # pieces that wait at most, between the clock of the air and that of the sound
TONE_PEAK = 8000                # a bit more than 12 dB below the loudest


def library():
    if not LIB.exists():
        raise SystemExit(f"{LIB.name} not found: run `make` in {LIB.parent} first")
    return ctypes.CDLL(str(LIB))


class Coder:
    def __init__(self):
        self.lib = library()
        self.state = ctypes.create_string_buffer(self.lib.fullrate_coder_size())

    def frame(self, samples):
        """The bytes of 160 samples."""
        out = ctypes.create_string_buffer(BYTES)
        self.lib.fullrate_encode(self.state, array("h", samples).tobytes(), out)
        return out.raw


class Decoder:
    def __init__(self):
        self.lib = library()
        self.state = ctypes.create_string_buffer(self.lib.fullrate_decoder_size())

    def samples(self, frame):
        """The samples of a frame; for None, one that is lost, the last one again, but quieter from the second on."""
        out = ctypes.create_string_buffer(2 * SAMPLES)
        self.lib.fullrate_decode(self.state, frame, out)
        return array("h", out.raw)


class Voice:
    """Says 160 samples after another, and is silent when it has no more."""

    def __init__(self, samples=()):
        self.all, self.at = array("h", samples), 0

    def next(self):
        samples = self.all[self.at:self.at + SAMPLES]
        self.at += SAMPLES
        return samples + SILENCE[len(samples):]

    def again(self):
        """From the start: another call begins."""
        self.at = 0


class Tone(Voice):
    def __init__(self, hertz, peak=TONE_PEAK):
        super().__init__()
        self.step, self.peak = 2 * math.pi * hertz / RATE, peak

    def next(self):
        self.at += SAMPLES
        return array("h", (round(self.peak * math.sin(self.step * n)) for n in range(self.at - SAMPLES, self.at)))


def from_wav(path):
    """The Voice in a WAV file of 16 bits, of any rate; of several channels the mean."""
    with wave.open(str(path)) as file:
        if file.getsampwidth() != 2:
            raise ValueError(f"{path} has {8 * file.getsampwidth()} bits a sample, and 16 are needed")
        channels, rate = file.getnchannels(), file.getframerate()
        samples = array("h", file.readframes(file.getnframes()))
    if sys.byteorder == "big":
        samples.byteswap()
    if channels > 1:
        samples = [sum(samples[at:at + channels]) // channels for at in range(0, len(samples) - channels + 1, channels)]
    return Voice(samples if rate == RATE else at_8_khz(samples, rate))


def at_8_khz(samples, rate):
    """Each new sample is the mean of the time it stands for, so that little of what is above 4 kHz comes back lower."""
    sums = [0]
    for sample in samples:
        sums.append(sums[-1] + sample)

    def until(time):            # the sum up to a time, in source samples
        whole = min(int(time), len(samples))
        return sums[whole] + ((time - whole) * samples[whole] if whole < len(samples) else 0)
    step, count = rate / RATE, len(samples) * RATE // rate
    return [round((until((n + 1) * step) - until(n * step)) / step) for n in range(count)]


def voice(text):
    """For the command line: a file's name, or a tone as 1000hz."""
    if text.lower().endswith("hz") and text[:-2].isdigit():
        hertz = int(text[:-2])
        if not 0 < hertz < RATE / 2:
            raise ValueError(f"a tone has to be below {RATE // 2} Hz")
        return Tone(hertz)
    return from_wav(text)


class Recording:
    """A WAV file, which is there from the first samples on."""

    def __init__(self, path):
        self.path, self.file = path, None

    def add(self, samples):
        if self.file is None:
            self.file = wave.open(str(self.path), "wb")
            self.file.setnchannels(1)
            self.file.setsampwidth(2)
            self.file.setframerate(RATE)
        self.file.writeframes(array("h", samples).tobytes())

    def close(self):
        if self.file:
            self.file.close()


class Phone:
    """The phone's codec, as its DSP has it: between the frames of a traffic
    channel, which come and go with the frames of the air, and the pieces of 20 ms
    of the sound's own clock. microphone is a Voice, listens() says whether it is on,
    and play gets the pieces that are heard."""

    def __init__(self, microphone, play, listens=lambda: True):
        self.microphone, self.play, self.listens = microphone, play, listens
        self.tones, self.at = (), 0
        self.begin()

    def begin(self):
        """A new call."""
        self.coder = self.decoder = None
        self.heard, self.said = collections.deque(maxlen=WAITING), collections.deque(maxlen=WAITING)
        self.microphone.again()

    # the traffic channel's side

    def hear(self, frame):
        self.decoder = self.decoder or Decoder()
        self.heard.append(self.decoder.samples(frame))

    def say(self):
        """The next frame to send: silence when there is no piece."""
        self.coder = self.coder or Coder()
        return self.coder.frame(self.said.popleft() if self.said else SILENCE)

    # the sound's side

    def next_said(self):
        piece = self.microphone.next()
        return piece if self.listens() else SILENCE

    def next_heard(self):
        """The next piece from the network, with the tones of the phone's own."""
        piece = self.heard.popleft() if self.heard else SILENCE
        if self.tones:
            hertz, peak = self.tones
            piece = array("h", (max(-0x8000, min(0x7fff, sample + round(sum(
                peak * math.sin(2 * math.pi * f * (self.at + n) / RATE) for f in hertz)))) for n, sample in enumerate(piece)))
        self.at += SAMPLES
        return piece

    def tone(self, hertz=(), peak=0):
        """Play these tones at once, until something else is asked for."""
        self.tones, self.at = (hertz, peak) if any(hertz) else (), 0


def strength(samples, hertz, rate=RATE):
    """How much of the samples is a tone, from 0 to 1, and its peak (Goertzel)."""
    turn, one, two = 2 * math.cos(2 * math.pi * hertz / rate), 0.0, 0.0
    for sample in samples:
        one, two = sample + turn * one - two, one
    power, total = one * one + two * two - turn * one * two, sum(v * v for v in samples)
    return (2 * power / len(samples) / total if total else 0.0), 2 * math.sqrt(max(power, 0)) / max(len(samples), 1)
