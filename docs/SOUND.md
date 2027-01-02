# How a sound gets to the codec (SC6531E / MOCOR)

What lies between an application that wants a sound and the codec of the Nokia 105 (TA-1423, SC6531E).
What a file's bytes mean is in [DECODERS.md](DECODERS.md), the codec's registers are in
[HARDWARE.md](HARDWARE.md#sound), and what sounds when is in [DRIVERS.md](DRIVERS.md#from-an-application-to-the-audio-driver).
The ledger has a row for each function (`symbols/sound.csv`, `player.csv`, `audio.csv`). All of this is read from the
code (**inferred**) unless it says otherwise.

- [From an application to the codec](#from-an-application-to-the-codec): a file, a tone, the radio, a call, a recording
- [Players](#players), [steps](#steps) and [devices](#devices)
- [What the services of `audio` are for](#what-the-services-of-audio-are-for)
- [What the DSP is handed](#what-the-dsp-is-handed): MP3 and AMR
- [Faults](#faults)

## From an application to the codec

A **file**, a melody of the phone or samples in memory pass seven layers:

| | Layer | Runs in | What it does |
|---|---|---|---|
| 1 | the audio service, `sound` | the application's task | makes a sound of a source (`0x04014660`), decides whether it may play, chooses the route (`0x04013cc0`) and gives commands (`0x040149ec`) |
| 2 | the requests, `player` | the same | a signal for T_AUDIO, and the wait for its answer ([below](#players)) |
| 3 | T_AUDIO and a player | T_AUDIO and the player's threads | reads the file and makes samples of 16 bits, one list for each side |
| 4 | the output of a sound (`0x080c9d98`) | the player's thread | hands each piece to a clone, has the [steps](#steps) work on it and puts it into the sound's ring, a **track**; waits while that is full |
| 5 | the device ARMVB (`0x081e84e2`) | what the end of a DMA calls (`0x0407914c`) | adds up the tracks that are on (`0x0822bf20`), 20 ms at a time, and clamps the sum |
| 6 | the audio HAL (`0x0403ebd4`) and the codec's driver | the same | the codec's paths, amplifiers and volumes; streams 0xc0000000 |
| 7 | DMA channels 6 and 5 | | 160 samples at a time from the ring of ARMVB to the codec's FIFOs |

There are 16 tracks (their state at `0x0438c470`, their rings at `0x0438c170`). A ring has one half for each side. A track joins the mix only when
as many samples wait in it as its player asks for, or when its player is at the end (`0x080ca12e`). Three marks in the ring tell T_AUDIO to give the
player's threads a higher priority, or the usual one again.

The speaker gets the mean of the two sides (observed, `tools/media_runs.py frames`: with 440 Hz on the left and 880 Hz on the right the DACs play
both, on both sides).

The other sources leave that way at different layers. The number is that of a source in `0x040364e4`, where the audio service opens it:

| | Source | Player | Who makes the sound | Device | Reaches the codec |
|---|---|---|---|---|---|
| 1, 2 | a WAV or a MIDI, as a file or in memory: melodies, and the keypad's tones | wav, MIDI64 | the ARM | ARMVB | by the DMA |
| 1, 2 | an MP3 | MP3 | the DSP, a frame at a time, and hands it back | ARMVB | by the DMA |
| 6 | a recording | record | | see below | |
| 7 | the two tones of a key in a call, for who holds the phone | DTMF_TONE | the DSP, by its command 0xb | LAYER1 | from the DSP |
| 8 | one of twelve signals of a call, such as ringing or busy (`0x081f0860`) | GENERIC_TONE | the DSP, by 0xf | LAYER1 | from the DSP |
| 9 | up to three frequencies | CUSTOM_TONE | the same | LAYER1 | from the DSP |
| 10 | a call | VOICE | the DSP, with the ARM's voice library in between | LAYER1 | from the DSP |
| 11 | the microphone back to the ear, for a test | VOICE | the same | LOOPBACKDEV | from the DSP |
| 12 | the radio | NULL_CODEC | the tuner | ARMVB_FM | directly: no sample reaches the ARM |
| 15 | the vibration | NULL_CODEC | the codec itself | ARMVB | [a tone of its own](HARDWARE.md#sound) |

So a tone in a call never passes the ARM's ring, and the volume and the route that count for it are those of the call.

**A call.** VOICE only tells the DSP to begin and to end (`0x080847d2`, `0x080847b2`). LAYER1 opens the codec's paths for the route by a record of NV item
0x1b0 and starts the streams 0xf0008000 or 0xf000a000, which give the codec to the DSP. Then, every 20 ms:

1. The DSP decodes what the network sent and hands the ARM 160 samples (`0x081fe244`).
2. T_LVVE, the [voice library](DECODERS.md#the-voice-of-a-call), works on them together with what the microphone gave (`0x08244034`).
3. They go back to the DSP by a ring, and from there to the codec. What the microphone hears goes the same way in the other direction (`0x081fe26c`, `0x081fe9f8`).

A call over the made-up network runs VOICE, LAYER1 and a signal by GENERIC_TONE (observed, `tools/stack_runs.py call --module audio`), but not the three steps: the emulator
plays what the network sent as the DSP would without the ARM's library. UPLINK_CODEC and
DOWNLINK_CODEC are for a headset whose sound the ARM has: they bring the speech from and to a device of the ARM instead. This phone has no such headset.

**A recording** (the player `record`) takes its samples from one of three places, by `0x080d234a`: the DSP's own record, with its codec for AMR; the voice library;
or both sides of a call, mixed (`0x080d222c`). The radio's comes from ARMVB_FM_AD. A coder thread makes ADPCM or leaves the samples, and a writer puts them
into the file, with the head at the end (`0x0823f6ae`).

## Players

A **player** is what makes sound out of something: a file, a tone, a call, the radio. `0x0800a422` registers all of
them at start (observed), with `0x0806c45e`. What a player brings:

| At | What |
|---|---|
| +0, +4 | its name and the endings of its files |
| +8 | how many samples have to wait before the output starts |
| +0xc | its type, which says what it may play beside |
| +0x10 | whether it is tried on a file whose own player doesn't know it |
| +0x14 | seven numbers: two priorities for its tasks, the higher first, four shares of the ring in percent, and whether the priority follows how full the ring is |
| +0x30 | its 20 functions |
| +0x80 | its extensions: functions with a name, which `0x0806c8ac` calls |

The functions, by their offset in that table (`0x0806c7c6`). T_AUDIO calls them (`0x040416f4`), and a player leaves out what it doesn't have:

| At | What | At | What |
|---|---|---|---|
| +0, +4 | make and free | +0x28 | go to a byte of the file |
| +8, +0xc | before and after playing | +0x2c | go to another position |
| +0x10, +0x14 | before going on, and after a pause | +0x30 | the speed of a tune: only MIDI64 has it (`0x0808b1ac`) |
| +0x18 | play | +0x3c | read the head of the file |
| +0x1c | stop | +0x40 | how far it is |
| +0x20 | pause | +0x44, +0x48 | the rate, and a new one |
| +0x24 | go on | +0x4c | go to a time |

**Requests.** An application doesn't call T_AUDIO but one of the functions from `0x081edb90` on. Each sends a signal and waits
until T_AUDIO has done it: 0xa63e opens a file, 0xa641 memory, 0xa64d what needs neither, 0xa647 and 0xa64a a recording, 0xa601
starts, 0xa604 stops, 0xa607 pauses, 0xa60a goes on, 0xa60d goes to a byte, 0xa610 sets the speed, 0xa625 closes, 0xa65c changes the device.

`tools/media_runs.py control` plays noise, which is at no two places the same, and gives these orders through the audio service (observed). After a pause no more
samples are decoded, and the next ones are those that were due. "Go to a byte" goes on with exactly that sample. The progress is in whole seconds and bytes, and
counts what was heard, not what was decoded.

The 16 players, in the order in which they are registered:

| Player | For | Decodes |
|---|---|---|
| MP3 | `.mp3` | the DSP; three threads of the ARM read, have decoded and put out |
| MIDI64 | `.mid`, the phone's melodies | T_MIDI ([DECODERS.md](DECODERS.md#sounds-from-files)) |
| wav | `.wav`: plain samples of 8 and 16 bits, ADPCM | T_WAV |
| record | recordings | |
| VOICE | a call | the DSP |
| CUSTOM_TONE, DTMF_TONE, GENERIC_TONE | up to three frequencies; the two of a key; the network's tones | the DSP |
| DSP_CODEC | coded speech that an application has or wants | the DSP |
| UPLINK_CODEC, DOWNLINK_CODEC | the two sides of a call on a device of the ARM | the DSP |
| NULL_CODEC | the radio and the vibration, which need a device but give no samples | nobody |
| CLONE_CODEC | the samples of another sound once more, on another device | |
| ARM_AD_CODEC, AD_OUTPUT_CODEC | what a device records: handed to a function, or straight to an output | |
| VOICE_PROCESS | the voice library's part in a call | the ARM |

Runs play MP3, MIDI64, wav, VOICE, GENERIC_TONE and NULL_CODEC, and a call opens VOICE_PROCESS (observed); the rest no run has reached.

**What may play together** (`0x081ed94c`). There are 20 types of players and five classes, and a class has a function that
decides about its types: in one only one may play at a time (`0x081e96b0`), in the others those with the same mark
may (`0x081e9628`), or those whose mark is 0 (`0x081e96f6`). A sound that is refused isn't started, and nothing is stopped for it:
making room is the audio service's work.

## Steps

A step works on a sound's samples between its player and its track (`0x08234438` registers one, `0x080c9a8a` runs them). There are two:

- **TRANS_SAMPLERATE** (`0x080845e0`) brings them from the sound's rate to the device's, or copies them if it is the same.
- **AUDENHA_EXP** (`0x0806d020`) chooses what each side gets: the left one, the right one, their mean, half their difference, or nothing. It is named after an equalizer, but
  that is in the codec: when a sound starts, the step works out [the codec's filters, level control and gains](HARDWARE.md#sound) from a record of NV item 0x1aa (`0x0806dd00`), and
  at the end switches them off. What an application sets, a kind of music or its own bands, goes into the same record by the step's commands (`0x0806d9cc`).

The step works for every device but PCMDEV (`0x0800ac78`).

## Devices

A device is where samples go to or come from. Eleven register with `0x08233488`, which takes a name, whether the device has tracks, and up to 24 functions:

| At | What | At | What |
|---|---|---|---|
| +0xc8, +0xcc | start and stop | +0xf0 | mute just before the last sample |
| +0xd0, +0xd4 | pause and go on | +0xfc, +0x100 | who hears of recorded samples: add and remove |
| +0xd8 | go over to a route | +0x104 | take recorded samples |
| +0xdc | volume | +0x110, +0x114 | how much it holds, in samples and in ms |
| +0xe0 | nothing calls it | +0x118 | the rate that it has for one that is asked for |
| +0xe4, +0xe8 | mute the microphone, the output | +0x11c, +0x120 | a sound joins, and leaves |
| +0xec | mute for the network's side | +0x124 | the vibration |

| Device | What it is | Runs |
|---|---|---|
| ARMVB | the DACs, for all that the ARM plays | every sound of `day` |
| ARMVB_RECORD | the microphone, for the ARM | none: nothing that the menus reach records from it |
| LAYER1 | the codec in the hands of the DSP, for a call | a call |
| LOOPBACKDEV | the same, for a test that plays the microphone | none |
| RECORD, MP4RECORD | the same, for a recording, and for one with a film | none |
| DSPDATA | the same, for what the DSP plays or records for an application | none |
| PCMDEV | a headset on a serial sound port | none: this phone has none |
| ARMVB_FM | the radio on the DACs | the radio |
| ARMVB_FM_AD | the radio, for a recording | none |
| BKMusic | music that the DSP mixes into a call | none |

ARMVB and ARMVB_FM keep the equalizer, PCMDEV has no volume, and only ARMVB, PCMDEV and BKMusic have tracks. "None" stands for the runs that this page rests on:
the scenarios, `tools/media_runs.py` and a call.

**Routes.** All devices count them alike: 0 Handset, 1 Handsfree, 2 Headset, 3 Headfree (headset and speaker), 5 BTHS (Bluetooth, which this phone hasn't). A route that changes is given to
every device in use (+0xd8), and each looks for its own record.

## What the services of `audio` are for

| Service | At | What for |
|---|---|---|
| devices and tracks | `0x08233488` to `0x082343a8` | who plays where: starts a device for its first sound and stops it after the last, changes the device of a sound that plays, and asks all outputs for the vibration |
| steps | `0x0823441c` to `0x0823476c` | the list of steps, their orders and their answers |
| the output of a sound | `0x080c9a58` to `0x080ca3c2` | steps, ring, marks and the end of a sound |
| audio modes | `0x04015a9c`, `0x081ee9fc` | NV item 7: nine records by name, Headset, Handset, Handsfree and the like, with what the DSP is given for a route; the calibration tool writes them |
| the codec's records | `0x080ca754` to `0x080caa40` | NV item 0x1aa: a record of 504 bytes for each route, with outputs, gains, filters and how to find a headset |
| the call's records | `0x080cac36` to `0x080cae7c` | NV item 0x1b0: 262 bytes for each of nine ways, with the same for the time in which the DSP has the codec |
| the voice library's records | `0x082347b8` to `0x08234a84` | items 0x1ac and 0x1ad: the settings of T_LVVE |
| the equalizer | `0x0806d020` to `0x0806df0c` | the step above, and items 0x1b7 to 0x1b9 for the kinds of music |
| the spectrum | `0x080ca4f0` to `0x080ca548` | moving bars: a transform of what plays next. No run asks for it |
| queues of frames | `0x080d5950` to `0x080d61fc` | buffers that go round between two threads, for MP3 |
| the DSP's audio service | `0x080850f0` to `0x0808561e` | T_AUD_DSP, which hands the DSP one order after the other and waits for its answer |
| the audio HAL | `0x0403e920` to `0x0403eeca` | streams and their users, the driver of the codec and the one of the FIFOs |

Each record has a name, by which everything looks for it, and each list has the same six functions: count, get, change in memory, and read and write the
NV item itself, for the calibration tool.

## What the DSP is handed

**MP3.** The ARM finds the frames and takes nothing else out of them than their heads and `main_data_begin`, the first 9 bits behind the head; the rest is the DSP's.
T_aud_demux reads the file and looks for a frame: a head, and another one where it ends (`0x082574d8`). It fills a queue of 8 frames.
T_AUD_decode takes them from there and gives T_AUD_DSP an order for each (`0x08244618`). That writes into the DSP's own memory,
which the ARM sees at `0x40019000` while bit 19 of `0x8b0001a0` is set (`0x08244a8e`, observed with `tools/media_runs.py frames`):

| At | Halfword | Example |
|---|---|---|
| +0 | the bytes of the frame, with its head | 417 |
| +2 | `main_data_begin` of the **next** frame: how many bytes of that one's data lie in this frame and those before it; 0 at the end of the file (inferred) | 31 |
| +4 | kilobits a second | 128 |
| +6 | the whole frame from its head on, two bytes in a halfword, the first one high | `fffb` ... |

The DSP is told by command 0x35 with 1 and the same three numbers. Before the first frame there is one with zeros, and the ARM waits until the DSP says that it is ready.
Its answer is the message 0x21, with the bytes of the samples of both sides together; the samples lie at `0x40019e00`, first the left side, then the right one, 16 bits each
(`0x08244b62`). Nothing says which layer a frame has or how many sides: the DSP has to take that from the head. The answer may take 3,000 ticks (`0x0808561e`); without one the
frame stays silent.

The DSP's program doesn't run in the emulator ([#62](https://github.com/rohit746/nokia105-emu/issues/62)), which takes the command and never answers. So an MP3 opens and shows its length, but
is silent. The case `frames` plays the DSP's side: it takes each frame out of that memory, compares it with the file, and answers with a tone, which then plays.

**AMR.** The phone writes it and can't read it:

- **Recording.** The DSP codes the microphone or the call (command 0x2b) and hands over frames of 13 to 32 bytes, by their mode, with one byte in each halfword. The ARM leaves out
  every second byte (`0x0823f5d0`) and writes them behind the head `#!AMR`. It can't say how loud such a recording is, so it gives a random number for the meter (`0x08082c68`).
- **Playing.** No player takes an AMR file. The DSP could decode speech: T_AUD_DSP has orders for it, 8 and 9 to play pieces and 10 and 11 to decode a frame that lies 1,536 bytes into
  the place of a channel (`0x08244bc8`). But nothing ever opens a channel for those (`0x0808517a`).

## Faults

- `0x081ee1a6`, the request for the speed of a tune, waits for the answer before it sends its signal, so its caller would hang. Only the audio service's command 0xe leads there
  (`0x04036bc4`), and no application was seen to give it.
- `0x0806d020` keeps what to do with the two sides for one sound. A second one that plays at the same time gets the right side on both outputs, whatever its route says.
- The last frame of an MP3 can be lost: the sound ends when the queue of frames is empty, though the last one may not have reached the DSP yet (observed: of a file with
  16 frames the last one never lay in the DSP's memory; `frames` therefore has one more than it looks at).
