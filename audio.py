"""Sound: the voice-band codec (VBC) and audio output.

The MMI mixes its sounds (ringtones, tones) on the ARM into 16-bit PCM
buffers, and the DMA controller (dma.py) feeds them to the VBC's DAC FIFOs, a
320-byte block (160 samples) at a time.

VBC (0x82003000, the "ARM_VB" voice-band codec of older Spreadtrum chips):
  +0x00 DAC 0 FIFO (left), +0x04 DAC 1 FIFO (right), one 16-bit sample per
  write; +0x10 how many samples a request to the DMA is for (kern 0x407f452:
  less one, at most 160, the DACs' in bits 8-15); +0x18 bit 15 the codec is on,
  bits 13 and 14 DAC 0 and DAC 1 ask the DMA for samples (kern 0x407f3d8). Before
  starting the DMA the driver primes both FIFOs with silence (kern 0x407f492).
  The gains, filters and the vibration are in codec.py.
The DAC's rate is the low 4 bits of 0x8a00200c, in the analogue block below (0x000224c8):
0 to 10 for 96,000 to 8,000 a second, by 0x00022434. Ringtones and alarms play at
32 kHz, keypad tones at 22.05 kHz (observed). That code 3 is 32 kHz was measured
too: played at 48 kHz, every note of Nokia Tune came out exactly 1.5x sharp (E6 at
1978 Hz instead of 1318.5, the whole tune 2.4 s instead of 3.6 s). Until the firmware
has set a rate, 32 kHz is taken: only silence plays then. The recording is always at
32 kHz; what plays at another rate is interpolated.

Who the codec works for is in 0x8b0001c4, one of the chip's global registers:
  bits 5, 6   DAC 0 and DAC 1 belong to the ARM, else to the DSP (0x0407f344; which
              is which by 0x0407f648, that gives the same two sides their FIFOs)
  bits 9, 10  what the codec plays comes from the ARM's side (0x0002083c)
  bit 2       the codec works for the ARM. The firmware clears it when the sound of a call
              begins (0x0407f7b2), with all of those set and +0x18 at 0, and sets it at its
              end: from then to there the codec is the DSP's (observed)
The FIFO of a DAC that isn't the ARM's takes nothing from it and asks the DMA
for nothing, and sound from the ARM's side is only heard while the codec plays
that side. The driver sets all four before it starts the DMA (observed).

The audio power-up sequence also waits on a small analogue control block
at 0x8a002000 (INTC line 16; pointer at RAM 0x4302ca0, helpers flash
0x224d0..0x225d2): after a ramp it starts through bit 14 of +0x0c, the
power state machine (kern 0x4066e66, scenario 13) enables the block's two
interrupts (+0x28 bits 0-1) and arms a 600 ms timer. Status +0x20 bit 5
is the one that ends the wait: the deferred handler (kern 0x4066ffc) calls
the timer's own callback for it. +0x24 is write-1-to-clear. Without the
interrupt every sound starts 600 ms late; the emulator raises it 20 ms
after it is enabled (the real ramp time is not known).

A DAC takes its samples from its FIFO or, with 1 in its two bits of +0x40, from the FM
tuner (kern 0x407f5dc), which bit 0 of +0x3c connects (kern 0x40177f6): no DMA then.

Behind the DACs are the codec's amplifiers, in the PMIC (0x82001380.., kern
0x402b1f0..0x402bfa0). An output sounds while a DAC channel is on (bits 11, 12
of 0x8200139c), its amplifier is on, and it is mixed in:
  loudspeaker  amplifier bits 0, 13 of 0x8200139c, mixer bits 5, 11 of 0x820013a0
  headphones   3, 4 and 8, 9
  earpiece     1, 5 and 2, unless its gain, bits 8-11 of 0x820013a4, is 15:
               that is how the firmware mutes it (kern 0x402b8dc)
Before them, bits 0 and 2 of 0x8a002000 switch DAC 0 and DAC 1 on, bits 1 and 3
the recording side's (0x000223c0, 0x000223dc): a DAC that is off plays silence.
What the DACs get while no output sounds is replaced by silence. The other
steps of the gains in 0x820013a4 are not applied: how loud each is, the
firmware doesn't say.

Each FIFO is modelled as a timeline: samples queue up behind the ones
already waiting and play at the sample rate. A DMA block completes when
its last sample would enter the 160-sample FIFO, which paces the guest's
mixer at the real sample rate. Output is written up to the current
emulated time to out/audio.wav (silences over MAX_SILENCE_S shortened) and,
in the live window, to ffplay through LivePlayer.
"""
import shutil
import subprocess
import threading
import time
import wave
from array import array
from functools import partial

import codec
import dma

AUD_CTL = 0x8a002000
AUD_DAC = (1 << 0, 1 << 2)
AUD_STS, AUD_CLR, AUD_EN = AUD_CTL + 0x20, AUD_CTL + 0x24, AUD_CTL + 0x28
AUD_DONE = 1 << 1           # status bit 5
AUD_IRQ_LINE = 16
AUD_RAMP_MS = 20

VBC_BASE = 0x82003000
VBC_DA = (VBC_BASE + 0x00, VBC_BASE + 0x04)
VBC_SIZE, VBC_CTL = VBC_BASE + 0x10, VBC_BASE + 0x18
VBC_DMA, VBC_ON = (1 << 13, 1 << 14), 1 << 15
VBC_RADIO, VBC_INPUTS = VBC_BASE + 0x3c, VBC_BASE + 0x40
RADIO_ON, INPUT_RADIO = 1 << 0, 1           # 2 bits a DAC, DAC 0 in the low ones
RADIO_LEAD_MS = 20                          # its sound is queued this far ahead
OUT_AMPS, OUT_MIX, OUT_GAIN = 0x8200139c, 0x820013a0, 0x820013a4
OUT_DAC = 1 << 11 | 1 << 12
OUTPUTS = ((1 << 0 | 1 << 13, 1 << 5 | 1 << 11),        # loudspeaker: amplifier, mixer
           (1 << 3 | 1 << 4, 1 << 8 | 1 << 9))          # headphones
EARPIECE_AMP, EARPIECE_MIX, EARPIECE_GAIN, EARPIECE_MUTED = 1 << 1 | 1 << 5, 1 << 2, 0xf00, 0xf00
ROUTE = 0x8b0001c4
ROUTE_DAC = (1 << 5, 1 << 6)
ROUTE_CODEC = 1 << 9 | 1 << 10
ROUTE_ARM = 1 << 2
AUD_ADC = 1 << 1 | 1 << 3                   # of AUD_CTL: the recording side
DAC_LINES = dma.PLAY_0, dma.PLAY_1      # the DMA's request lines
FIFO_SAMPLES = 160
OUT_RATE = 32000
DAC_RATE = 0x8a00200c
DAC_RATES = (96000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 9600, 8000)
# a longer silence between sounds is shortened to this in the WAV file (a
# night of it would be 4 GB), which also has a limit: past it sound only
# plays
MAX_SILENCE_S = 300
MAX_WAV_BYTES = 2 << 30


class Vbc:
    """The two DAC FIFOs as sample timelines, written out as stereo PCM.

    Sample positions are absolute indexes at OUT_RATE counted from the start
    of the run. end[ch] is where the samples queued on DAC ch run out; new
    samples queue behind it, or start now if it has run dry."""

    def __init__(self, machine, wav_path):
        self.m = machine
        self.wav_path = wav_path
        self.live = False           # live.py: also play through ffplay
        self.written = 0            # frames before this index are written out
        self.pending = array("h")   # stereo frames from `written` on
        self.end = [0, 0]
        self.resamplers = [Resampler(), Resampler()]
        self.codec = codec.Codec(machine, log=lambda line: print(f"[block {machine.nblocks}] {line}"))
        self.loud_until = 0         # where the last non-silent samples end
        self.samples = 0            # samples received, both DACs
        self.wav = None
        self.wav_bytes = 0
        self.player = None

    def registers(self):
        writes = {a: partial(self.on_fifo_write, ch) for ch, a in enumerate(VBC_DA)}
        return {}, writes | self.codec.registers()[1] | {ROUTE: self.on_route, VBC_CTL: self.on_route}

    def connect(self, controller):
        """Have the DMA controller feed the DACs: each takes all of a transfer
        at once, and says when its last sample is in the FIFO."""
        for ch, line in enumerate(DAC_LINES):
            controller.feeds[line] = lambda data, ch=ch: self.push(ch, array("h", data))
        self.on_route(self.m.regs.get(ROUTE, 0))

    def on_route(self, value):
        for ch, line in enumerate(DAC_LINES):
            self.m.dma.request(line, self.takes_dma(ch))

    def is_arms(self, ch):
        """Whether DAC ch belongs to the ARM."""
        return bool(self.m.regs.get(ROUTE, 0) & ROUTE_DAC[ch])

    def takes_dma(self, ch):
        """Whether DAC ch asks the DMA for samples."""
        return self.is_arms(ch) and bool(self.m.regs.get(VBC_CTL, 0) & VBC_DMA[ch])

    def rate(self):
        """Samples a second that the DACs play."""
        code = self.m.regs.get(DAC_RATE)
        return OUT_RATE if code is None else DAC_RATES[min(code & 0xf, len(DAC_RATES) - 1)]

    def request(self):
        """How many samples the FIFO asks for, before it runs dry."""
        return (self.m.regs.get(VBC_SIZE, (FIFO_SAMPLES - 1) << 8) >> 8 & 0xff) + 1

    def now(self):
        return self.m.nblocks * OUT_RATE // (1000 * self.m.blocks_per_ms)

    def is_dsps(self):
        """Whether the codec works for the DSP, as in a call."""
        return not self.m.regs.get(ROUTE, ROUTE_ARM) & ROUTE_ARM

    def audible(self, dsp=False):
        """Whether the codec passes on to an output what the ARM plays, for which it has to be on and play the ARM's
        side, or what the DSP does."""
        if dsp:
            if not self.is_dsps():
                return False
        elif not self.m.regs.get(ROUTE, 0) & ROUTE_CODEC or not self.m.regs.get(VBC_CTL, 0) & VBC_ON:
            return False
        amps, mix, gain = (self.m.regs.get(a, 0) for a in (OUT_AMPS, OUT_MIX, OUT_GAIN))
        return bool(amps & OUT_DAC) and (
            any(amps & amp and mix & mixer for amp, mixer in OUTPUTS)
            or bool(amps & EARPIECE_AMP and mix & EARPIECE_MIX) and gain & EARPIECE_GAIN != EARPIECE_MUTED)

    def dac_on(self, ch):
        return bool(self.m.regs.get(AUD_CTL, 0) & AUD_DAC[ch])

    def hear(self, samples):
        """The DSP plays the speech of a call, the same on both DACs."""
        for ch in range(len(VBC_DA)):
            self.push(ch, samples, dsp=True)

    def listens(self):
        """Whether the DSP gets what the microphone hears."""
        return self.is_dsps() and bool(self.m.regs.get(AUD_CTL, 0) & AUD_ADC)

    def push(self, ch, samples, dsp=False):
        """Queue samples on DAC ch. Returns the block time at which the last
        one enters the FIFO, i.e. when a DMA block feeding them completes."""
        samples = self.codec.play(ch, samples) if self.dac_on(ch) and self.audible(dsp) else [0] * len(samples)
        rate = self.rate()
        self.flush()
        self.samples += len(samples)
        start = max(self.end[ch], self.now())
        samples = self.resamplers[ch].frames(samples, rate, fresh=start > self.end[ch])
        stop = start + len(samples)
        need = 2 * (stop - self.written) - len(self.pending)
        if need > 0:
            self.pending.extend(array("h", bytes(2 * need)))
        base = 2 * (start - self.written) + ch
        self.pending[base:base + 2 * len(samples):2] = array("h", samples)
        self.end[ch] = stop
        if any(samples):
            self.loud_until = max(self.loud_until, stop)
        return (stop - self.request() * OUT_RATE // rate) * 1000 * self.m.blocks_per_ms // OUT_RATE

    def play_radio(self, wave):
        """Queue what the tuner plays next on the DACs that take it: wave(count, rate)
        gives its next samples. Returns whether any does and is heard."""
        inputs = self.m.regs.get(VBC_INPUTS, 0)
        dacs = [ch for ch in range(len(VBC_DA)) if inputs >> 2 * ch & 3 == INPUT_RADIO and self.dac_on(ch)]
        if not dacs or not self.m.regs.get(VBC_RADIO, 0) & RADIO_ON or not self.audible():
            return False
        now, rate = self.now(), self.rate()
        frames = now + RADIO_LEAD_MS * OUT_RATE // 1000 - max(now, min(self.end[ch] for ch in dacs))
        if frames > 0:
            samples = wave(frames * rate // OUT_RATE, rate)
            for ch in dacs:
                self.push(ch, samples)
        return True

    def sounding(self, margin_ms=200):
        """Whether something audible is playing now or ended within
        margin_ms (the gaps between notes)."""
        return self.loud_until + margin_ms * OUT_RATE // 1000 > self.now()

    def on_fifo_write(self, ch, value):
        if not self.is_arms(ch):
            return
        sample = value & 0xffff
        self.push(ch, [sample - 0x10000 if sample & 0x8000 else sample])

    def flush(self):
        """Write out the frames up to now."""
        upto = self.now()
        n = upto - self.written
        if n <= 0:
            return
        # the queued frames up to here; the rest is silence after them
        queued = min(len(self.pending) // 2, n)
        data = self.pending[:2 * queued].tobytes()
        del self.pending[:2 * queued]
        self.written = upto
        if not self.samples:
            return                  # nothing has played yet
        self.record(data)
        silence = min(n - queued, MAX_SILENCE_S * OUT_RATE)
        for at in range(0, silence, OUT_RATE):
            self.record(bytes(4 * min(OUT_RATE, silence - at)))
        # the speaker only gets the queued part: the silence between sounds
        # arrives all at once with the next sound and would delay it
        if self.live and data:
            self.play(data)

    def record(self, data):
        """Append to the WAV file, up to the size its 32-bit header allows."""
        if not data or self.wav_bytes + len(data) > MAX_WAV_BYTES:
            return
        if self.wav is None:
            self.wav = wave.open(str(self.wav_path), "wb")
            self.wav.setnchannels(2)
            self.wav.setsampwidth(2)
            self.wav.setframerate(OUT_RATE)
        self.wav.writeframes(data)
        self.wav_bytes += len(data)

    def player_command(self):
        """ffplay reading raw stereo PCM from stdin, or None."""
        exe = shutil.which("ffplay")
        if not exe:
            print("audio: ffplay not found (install ffmpeg); sound goes to out/audio.wav only")
            return None
        return [exe, "-nodisp", "-autoexit", "-loglevel", "quiet", "-fflags", "nobuffer",
                "-probesize", "32", "-analyzeduration", "0", "-f", "s16le", "-ar", str(OUT_RATE),
                "-ch_layout", "stereo", "-i", "-"]

    def play(self, data):
        if self.player is None:
            cmd = self.player_command()
            if not cmd:
                self.live = False
                return
            self.player = LivePlayer(cmd)
        self.player.feed(data)

    def close(self):
        self.flush()
        if self.wav:
            self.wav.close()
        if self.player:
            self.player.close()


class Resampler:
    """Turns the samples of a DAC into frames at OUT_RATE, by interpolation."""

    def __init__(self):
        self.rate = OUT_RATE
        self.before = 0         # the last sample
        self.at = 0             # where the next frame is after it, in parts of OUT_RATE of a sample

    def frames(self, samples, rate, fresh):
        """fresh: nothing plays before these samples."""
        if rate != self.rate or fresh:
            self.rate, self.before, self.at = rate, 0, 0
        if rate == OUT_RATE:
            return samples
        samples = [self.before, *samples]
        end = (len(samples) - 1) * OUT_RATE
        frames = []
        for at in range(self.at, end, rate):
            i, part = divmod(at, OUT_RATE)
            frames.append(samples[i] + (samples[i + 1] - samples[i]) * part // OUT_RATE)
        self.at += len(frames) * rate - end
        self.before = samples[-1]
        return frames


class LivePlayer:
    """Feeds ffplay a continuous real-time stream, the way a sound card is
    fed: every 10 ms a thread sends the next 10 ms, the phone's samples when
    there are any and silence otherwise. ffplay does not play short bursts
    with gaps between them reliably, which is all the phone produces for a
    key beep. Samples are queued for at most MAX_QUEUE_MS, so latency stays
    bounded when the emulator delivers them in a rush."""

    TICK_MS = 10
    LEAD_MS = 30            # stay this far ahead of the wall clock
    MAX_QUEUE_MS = 150

    def __init__(self, cmd):
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)
        self.queue = bytearray()
        self.lock = threading.Lock()
        self.running = True
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def feed(self, data):
        with self.lock:
            self.queue += data
            excess = len(self.queue) - 4 * OUT_RATE * self.MAX_QUEUE_MS // 1000
            if excess > 0:
                del self.queue[:excess]

    def run(self):
        start, sent = time.monotonic(), 0
        while self.running:
            due = int((time.monotonic() - start) * OUT_RATE) + OUT_RATE * self.LEAD_MS // 1000
            n = due - sent
            if n > 0:
                with self.lock:
                    take = min(len(self.queue) // 4, n)
                    data = bytes(self.queue[:4 * take])
                    del self.queue[:4 * take]
                try:
                    self.proc.stdin.write(data + bytes(4 * (n - take)))
                    self.proc.stdin.flush()
                except OSError:
                    return
                sent = due
            time.sleep(self.TICK_MS / 1000)

    def close(self):
        self.running = False
        self.thread.join(timeout=1)
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.proc.terminate()


class AudCtl:
    """The analogue control block at 0x8a002000: see the module docstring."""

    def __init__(self, machine):
        self.m = machine
        self.flags = 0          # bit 0 -> status bit 4, bit 1 -> status bit 5
        self.ramps = 0

    def registers(self):
        return {AUD_STS: self.read_status}, {AUD_CLR: self.on_clear, AUD_EN: self.on_enable}

    def read_status(self):
        return self.m.regs.get(AUD_STS, 0) & 3 | self.flags << 4

    def on_clear(self, value):
        self.flags &= ~value & 3
        self.update_line()

    def on_enable(self, value):
        if value & AUD_DONE and not self.flags & AUD_DONE:
            self.m.schedule(AUD_RAMP_MS * self.m.blocks_per_ms, self.ramp_done)
        self.update_line()

    def ramp_done(self):
        self.flags |= AUD_DONE
        self.ramps += 1
        self.update_line()

    def update_line(self):
        self.m.intc.set_line(AUD_IRQ_LINE, self.flags & self.m.regs.get(AUD_EN, 0))
