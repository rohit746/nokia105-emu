#!/usr/bin/env python3
"""What the unmodified firmware does with calls over the made-up network
(callcontrol.py, docs/NETWORK.md): it calls, is called, refuses a call and
misses one, and gets a short message during one. Either side ends them, and what
each side says reaches the other.

usage: .venv/bin/python -I tools/call_runs.py check             all of RUNS (make calls)
       .venv/bin/python -I tools/call_runs.py show [NAME ...]   what went by in them, step by step
           --screens DIR   save every screen of each run there: keep them here

Each run is one of tools/cell_runs.py, with a phone that has nothing of its
owner. The other party says a tone of 1000 Hz and the phone's microphone hears
one of 440 Hz. What comes out at the other end has to be that tone and nothing
else, for as long as the call lasts: at the phone's end it is measured behind
the DACs, in audio.wav, and at the other one in heard.wav.
"""
import sys
import wave
from array import array
from functools import partial
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import audio  # noqa: E402
import callcontrol  # noqa: E402
import cell_runs  # noqa: E402
import lcd  # noqa: E402
import options  # noqa: E402
import sms  # noqa: E402
import speech  # noqa: E402
from cell_runs import PIN, REGISTERS, Run, in_ms  # noqa: E402

THEIRS, OURS = 1000, 440        # Hz: what the other party says, and the phone's side
SOUND = "--voice", f"{THEIRS}hz", "--microphone", f"{OURS}hz"
WINDOW_S = 0.25                 # what is measured at a time
SETTLES_S = 2.0                 # at the start of a call: the firmware's own filters need a while
PURE, LOUD = 0.9, 2000          # how much of a window is the tone at least, and its peak
HOME_MS = 20_500                # the home screen is there, before anything goes on
SOFT_KEYS = 142                 # the line where the soft keys' names begin

FOR_A_CALL = ("network ASSIGNMENT COMMAND", "phone ASSIGNMENT COMPLETE")
CALLS = (*REGISTERS, "phone CHANNEL REQUEST", "phone CM SERVICE REQUEST", "phone CIPHERING MODE COMPLETE", "phone SETUP",
         "network CALL PROCEEDING", *FOR_A_CALL, "network ALERTING", "network CONNECT", "phone CONNECT ACKNOWLEDGE")
IS_CALLED = (*REGISTERS, "network PAGING REQUEST TYPE 1", "phone PAGING RESPONSE", "phone CIPHERING MODE COMPLETE", "network SETUP",
             "phone CALL CONFIRMED", *FOR_A_CALL, "phone ALERTING")
ANSWERS = "phone CONNECT", "network CONNECT ACKNOWLEDGE"
PHONE_ENDS = "phone DISCONNECT", "network RELEASE", "phone RELEASE COMPLETE", "network CHANNEL RELEASE"
THEY_END = "network DISCONNECT", "phone RELEASE", "network RELEASE COMPLETE", "network CHANNEL RELEASE"
DIAL = PIN + "15000 R:400 5 5 5 0 1 2 3 c:"


def soft_keys(phone):
    return bytes(memoryview(phone.panel.fb)[SOFT_KEYS * lcd.WIDTH:])


def watch(phone, *actions):
    """Note the home screen, and when calls are connected, one side hangs up and they are over; and do something then."""
    phone.home, phone.talks = None, []
    in_ms(phone, HOME_MS, lambda: setattr(phone, "home", soft_keys(phone)))
    calls = phone.network.calls

    def talking(call):
        phone.talks.append([phone.nblocks, None])
        call.connection.ended.append(partial(over, phone.talks[-1]))
        for ms, action in actions:
            in_ms(phone, ms, lambda action=action: action(phone))

    def over(talk):
        talk[1] = phone.nblocks
    log = phone.network.log

    def logged(line):
        if " DISCONNECT " in line:
            phone.hung_up = phone.nblocks
        log(line)
    phone.network.log = logged
    calls.talking = talking
    play = phone.dsp.speech.play

    def played(samples):
        phone.played_until = phone.nblocks
        play(samples)
    phone.dsp.speech.play = played


def sound(path, end_s):
    """(samples of one channel, rate, when the first one was) of a recording that ended at a time."""
    with wave.open(str(path)) as file:
        samples = array("h", file.readframes(file.getnframes()))[::file.getnchannels()]
        return samples, file.getframerate(), end_s - len(samples) / file.getframerate()


def isnt_tone(samples, rate, hertz, what):
    """What is wrong with a recording that ought to be one tone all the time, or None."""
    size = round(WINDOW_S * rate)
    if len(samples) < 4 * size:
        return f"{what}: only {len(samples) / rate:.2f} s of sound"
    for at in range(0, len(samples) - size + 1, size):
        pure, peak = speech.strength(samples[at:at + size], hertz, rate)
        if pure < PURE or peak < LOUD:
            return f"{what}: {pure:.0%} of the sound is the tone of {hertz} Hz, {at / rate:.2f} s after it settled, with a peak of {peak:.0f}"
    return None


def is_over(phone, calls=1):
    """What is wrong with a phone after its calls, or None: everybody's channels and the codec, and the screen."""
    if len(phone.network.calls.log) != calls or phone.network.calls.calls:
        return f"there were {len(phone.network.calls.log)} calls, and {len(phone.network.calls.calls)} go on"
    if any(any(its.channels) or its.traffic for its in phone.network.cells):
        return "a channel is still taken"
    if phone.vbc.is_dsps() or any(phone.dsp.speaks) or phone.dsp.by_arm:
        return "the sound of a call is still on"
    if phone.home is None or soft_keys(phone) != phone.home:
        return "it isn't back on its home screen"
    if phone.dsp.seen["late piece"] > 2 * calls:        # the first of each way has none before it
        return f"the firmware was late with {phone.dsp.seen['late piece']} pieces of speech"
    return cell_runs.is_registered(phone)


def talked(phone, until_ms=0, also=lambda phone: None):
    """And with its sound. until_ms: how long after the start of the call only the tone is heard, for 0 until one side hangs up."""
    wrong = is_over(phone)
    if wrong:
        return wrong
    begin, end, played, hung_up = (block / 1000 / options.BLOCKS_PER_MS
                                   for block in (*phone.talks[0], phone.played_until, phone.hung_up))
    if abs(end - played) > 1:
        return f"the sound of the call ended {played - end:+.1f} s after it"
    phone.vbc.flush()
    samples, rate, first = sound(phone.args.out / "audio.wav", phone.vbc.written / audio.OUT_RATE)
    stop = begin + until_ms / 1000 if until_ms else hung_up
    wrong = isnt_tone(samples[round((begin + 1 - first) * rate):round((stop - first) * rate)], rate, THEIRS, "the phone plays")
    if wrong:
        return wrong
    samples, rate, _ = sound(phone.args.out / "heard.wav", 0)
    stop = round((until_ms / 1000 if until_ms else len(samples) / rate - 0.5) * rate)
    return isnt_tone(samples[round(SETTLES_S * rate):stop], rate, OURS, "the other party hears") or also(phone)


def key_and_mute(phone):
    """The key's two tones are heard on the phone, and nothing at the other end after it was muted."""
    call = phone.network.calls.log[0]
    if call.keys != "7":
        return f"the network heard the keys {call.keys!r}"
    samples, rate, _ = sound(phone.args.out / "heard.wav", 0)
    if max(map(abs, samples[-rate:])) > 100:
        return "the other party hears a phone that is muted"
    return None


def message_came(phone):
    """A short message came while they spoke (24.011 2.2). The phone says so with a tone of its own then."""
    messages = phone.centre.messages
    return None if [message.state for message in messages] == [sms.DELIVERED] else f"the message: {messages}"


RUNS = {
    "the phone calls, and ends it": Run(
        DIAL + "15000 e:6000", (*CALLS, *PHONE_ENDS), talked, ("5550123", "Calling"), more=SOUND, before=watch),
    "it is called, and the other party ends it": Run(
        PIN + "15500 c:16000", (*IS_CALLED, *ANSWERS, *THEY_END), talked, (callcontrol.NUMBER,),
        more=(*SOUND, "--ring", "24000"), before=lambda phone: watch(phone, (8000, lambda phone: phone.network.calls.hang_up()))),
    "a short message comes meanwhile": Run(
        PIN + "15500 c:20000 R:1500", (*IS_CALLED, *ANSWERS, "network CP-DATA", "phone CP-ACK", "phone CP-DATA", *THEY_END),
        partial(talked, until_ms=4000, also=message_came), (callcontrol.NUMBER,), more=(*SOUND, "--ring", "24000", "--sms", "28500:5550101:Made up"),
        before=lambda phone: watch(phone, (14_000, lambda phone: phone.network.calls.hang_up()))),
    "it presses a key, and mutes itself": Run(
        DIAL + "10500 7:1500 R:1000 L:1500 dx5:300 s:3000 e:6000", (*CALLS, "phone START DTMF", "phone STOP DTMF", *PHONE_ENDS),
        partial(talked, until_ms=4000, also=key_and_mute), ("Muted",), more=SOUND, before=watch),
    "it refuses a call": Run(
        PIN + "15500 e:6000", (*IS_CALLED, *PHONE_ENDS), is_over, (callcontrol.NUMBER,), never=ANSWERS,
        more=(*SOUND, "--ring", "24000"), before=watch),
    "nobody takes the call": Run(
        PIN + "20500", (*IS_CALLED, *THEY_END), lambda phone: None if not phone.network.calls.calls else "it still rings",
        (callcontrol.NUMBER,), never=ANSWERS, more=(*SOUND, "--ring", "22000"),
        before=lambda phone: (watch(phone), in_ms(phone, 27_000, lambda: phone.network.calls.hang_up()))),
}


def run(name, flash, screens=None):
    return cell_runs.run(name, flash, screens, RUNS)


if __name__ == "__main__":
    cell_runs.main(RUNS, run, __doc__)
