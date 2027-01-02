# The mailbox of the DSP

How the ARM of the Nokia 105 (TA-1423, SC6531E) and its DSP talk: the memory they share at
`0x30000000`, the commands and answers in it, the interrupts, and who waits for what. It is
written from the ARM's side. The DSP's own code is in [DSP-CODE.md](DSP-CODE.md). It doesn't run in the
emulator: `dsp.py` answers in its place, as far as layer 1 needs to register with a network, to rest on a cell and to
have a call there, with its speech. Of the other sounds that the DSP can play and record, none is there.

- [dsp-memory.csv](dsp-memory.csv): the layout, a row for each field, with the functions of the
  firmware that write and read it.
- [dsp-messages.csv](dsp-messages.csv): the catalogue, a row for each command, message, frame,
  block, table and word: what it carries, the code that sends or takes it, what the firmware
  **needs** in the answer to go on, and what the **emulator** gives.

`make mailbox`, a part of `make test`, checks both against the firmware's code.

## How sure this is

| `seen` | |
|---|---|
| `observed` | the phone does it in the emulator |
| `played` | it does it only with the made-up network ([NETWORK.md](NETWORK.md)), in the sessions `cell`, `late` and `call` of `tools/dspplay.py` |
| `inferred` | read in the code only |

What `dsp.py` answers is made up from what the firmware does with it. So `observed` and `played` say how the
firmware behaves with such an answer; that a real DSP gives the same one is always inferred.

`tools/dspaccess.py` finds the accesses. It follows each pointer into the memory from where the
code makes it, or takes it from a word that keeps it, through registers, the stack, the
functions it is given to and those that return it. An access is an instruction that reads or
writes the memory, or a call that hands a pointer of the caller's own to a function that does,
as to a copy. Every access has to fall into a field whose row names its function:

| | Accesses | With a row | Without |
|---|---:|---:|---:|
| The shared memory | 337 | 337 | 0 |
| The window into the DSP's own | 19 | 19 | 0 |

Before this page none had one: there was no list of messages, and 72 of the 337 were at places
that no page named. 40 more instructions, in the copies and in the functions for speech, only get
the pointer from their callers. The sessions agree: each of the 97 blocks of code that touch the
memory in them is one that the finder has, at the place it says.

What it can't see are pointers that come in a structure of another task and calls of a function
that was kept; `HANDED` and `KEPT_CALLS` in `tools/dspaccess.py` list those by hand, six in all.
Neither would it see a pointer that the firmware works out in some other way. No run showed one.

## The memory

Two bytes at a time: `0x0001ac58` copies by halfwords, and what one side polls while the other
writes is written until it reads back right and read until two readings agree, seven times at most
(`0x0402f568`, `0x0402f57e`). The ARM keeps the address at `0x042fc3e8` for layer 1 and at
`0x042f9e94` for the words at the end.

| From | What | Entries | Written, taken |
|---|---|---|---|
| `+0x000` | frames, one for each 4.6 ms: what to receive, send or measure | 26 of 22 bytes | `+0x23c`, `+0x23e` |
| `+0x240` | blocks to send | 4 of 62 bytes | `+0x338`, `+0x33a` |
| `+0x33c` | commands: a number and four halfwords | 8 of 10 bytes | `+0x38c`, `+0x38e` |
| `+0x390` | messages of the DSP, the same way | 8 of 10 bytes | `+0x3e0`, `+0x3e2` |
| `+0x3e4` | timing advance, mode of the channel, power, when a cipher counts | | |
| `+0x40c` | received blocks | 6 of 72 bytes | `+0x5bc`, `+0x5be` |
| `+0x5c0` | measured levels | 30 of 8 bytes | `+0x6b0`, `+0x6b2` |
| `+0x6ec` | counts of the pieces of sound | | |
| `+0x6f6` | what the last command says: a table, a piece of the patch, settings, sound | | |
| `+0xeea` | three more channels to measure for each of the 26 frames | 26 of 6 bytes | |
| `+0xf88` | the cells' SIMs, the temperature and the battery | | |
| `+0xfa0` | levels by receive path | 7 of 4 bytes | `+0xfbc`, `+0xfbe` |
| `+0xfda` | words for the start, the sleep, and the two ways past layer 1 (`+0xfe0`, `+0xff0`) | | |

**The rings** work alike (observed for commands, messages, frames and levels, played for blocks both ways). The number behind the
entries is the place of the last one written, so the writer adds one, fills that entry and then
moves the number; the other side keeps the place of the last one it took. A ring is empty when both
are the same.

- When the ring of commands is full the ARM doesn't wait. It sets both numbers to 0 and goes
  on at 1: the commands that lay there are lost (`0x0402dfee`). So it does with the blocks to
  send (`0x0402dece`). A DSP that is slow to take commands loses them.
- When the ring of frames is full the phone stops with an assertion (`0x0402dd52`).

Nothing of the ARM's touches `+0x3ea`, `+0x3f8` to `+0x40b`, `+0x6b4` to `+0x6eb`, `+0x6f4`,
`+0xf86`, `+0xf98` to `+0xf9b`, `+0xfc0` to `+0xfd9` and `+0xfdc`, but to clear them.

**The window.** `0x40019000` is the DSP's own memory, 8 KB of it. The ARM may read and write there
only while it has bit 19 of `0x8b0001a0` set, with its interrupts off (`0x040674b4`). It is for
sounds that the DSP decodes or mixes (command 35, messages 16 and 21). Inferred, but for the frames of MP3, which
[`tools/media_runs.py frames`](SOUND.md#what-the-dsp-is-handed) takes out of it while it plays the DSP's side.

## Interrupts

| | Raised by | Ended by | What for |
|---|---|---|---|
| ARM to DSP | bit 0 of `0x8b000160` (`0x04009918`) | the DSP | a command lies in the ring; one interrupt for each |
| ARM to DSP | bit 1 of `0x8b000160` | the DSP | the word at `+0xfe0`, past layer 1: before a restart and after an assertion |
| DSP to ARM, IRQ 21 | bit 2 of `0x8b000140` | bit 2 of `0x8b000160` | while it starts: it took the last piece (`0x04009884`). Later: messages lie in the ring (`0x0404a8a8`) |
| DSP to ARM, FIQ 21 | | bit 3 of `0x8b000160` | the word at `+0xff0`: how long to sleep, or an assertion (`0x04009934`) |

`0x0404a8a8` ends the interrupt first and then takes messages until the ring is empty, so several
may come with one interrupt. Most become a signal for layer 1; a few set an event that its task
waits for, or call a function. A number that it doesn't know stops the phone with an assertion:
4 aside, whose bits it looks at itself, those are 12, 17, 18, 1b to 1f, 29 to 30 and all above 32.

## The start

1. The DSP runs its ROM. The ARM writes 1 to `+0x000` and waits for bit 0 of `+0x002`. Then it
   sends the program in pieces of 0x400 halfwords: place, size and words, a 3 to say so, and a 4
   to have it taken (`0x04009644`). A piece is asked for again after 10,000 looks at the answer.
2. The ARM holds the DSP in reset and lets it go again, now with its program (`0x0400989a`). Bit 16 of
   `0x8b0001a0` tells the two starts apart: it is set for the ROM and clear for the program. The low 16 bits say
   where the DSP starts (`0x0001dc52`), and bits 18 to 21 open its memories to the ARM (`0x00011068`). The ARM
   changes each of these and writes the others back as it read them, and waits for none (inferred, from a
   search of all programs). It clears the memory up to `+0xfbf` three times more, and writes 0x8181 to
   `+0xffe`: whatever the DSP puts into a ring before that is lost.
3. `0x0404adda` gives the DSP its patch, in 50 pieces, and then the tables 10, 01, 03 to 0f and 10,
   each with the command 00, and waits for a message 0f before the next. The first two tables come
   at once, so from there on two commands are open.
4. Layer 1 goes to rest: the command 2f with 1, a long sleep in the ring of frames, and the command 01.
5. Its own power sweep, or radio resources', starts it: the commands 1f, 02 and 1b, then 01 again.

## Frames

From the command 01 on the DSP goes through the ring of frames, one every 4.6 ms, and moves
`+0x23e`. Layer 1 queues only a few at a time. It marks one of them, and when the DSP comes to
that one it has to send the message 04 with the marks, whose lowest bit has layer 1 queue the
next. So these two, the number that moves and the message 04, keep layer 1 going.

A mark is one of the bits 9 to 14 of the frame's first halfword, together with bit 15. That the DSP hands
the six bits back as they are is inferred. It fits everything that sets one: the frame of an access
burst has the bit whose signal says that the burst was sent (`0x0404b4be`, `0x0404840e`), the last
one before a change of the channel the bit whose signal starts that change (`0x0402de56`). With such marks the
phone registers.

The kinds of frames are in the catalogue. Two of them are what a phone without a network does:
`0b` measures up to six channels, and `09` searches a cell for 13 frames. On a cell it receives (`02`), sends (`05`) and
asks for a channel (`06`, or `07` when the frame is also to receive). In a call it is `04`, with `03` for the slow channel.

**Whose numbers.** After a search the ARM works out by how much the cell's numbers differ from its own (`0x040491ec`). When it
camps on a cell it takes the cell's as its own and changes those of the queued frames as well (`0x04046270`). So the number in a
frame isn't what the DSP can listen by. `dsp.py` goes by the time: it counts frames from the moment the phone is switched on, and a
cell knows what it sends in each.

**A block takes four frames**, and their bursts are numbered in bits 0 and 1 of `+2` for a received one, 2 and 3 for one that is
sent. Which block is sent is in bits 12 to 15 of `+6`, by the kinds of the ring at `+0x240`: 1 the slow channel's, 2 an SDCCH's
(`0x0404c786`).

**Frames that last.** A sleep and a search are one frame in the ring and take the time of many. Their number is
that of the last frame they cover: the next one queued has the number behind it, and the first one queued
after 13 frames of searching is 13 further on (observed, in the sessions). So the DSP stays at such a frame until
that many have gone by.

**A sleep that is broken off.** With the command 1f the ARM takes back what it queued behind the sleep. It goes on
from the sleep's number, less the frames that the message 0a says are missing (`0x0402e77e`, `0x0402e6be`). So b of
that message has to count the frames that have begun, or all later numbers are wrong. When the DSP hasn't come to
the sleep yet, the ARM says so with b = 1: then only what is behind the sleep is taken back, and the DSP has to work off
the frames before it first (inferred, from the same functions).

## Who waits for what

Played here means the search session with one answer left out, `tools/dspplay.py run search --without ...`.

| What doesn't come | What happens |
|---|---|
| bits of `+0x002` or the interrupt during the upload | the ARM asks again and again, and the phone doesn't start (inferred, `0x04009644`) |
| message 0f for a table | the task of layer 1 waits without a limit; the phone goes on without it (the session `silent`) |
| message 0f for a piece of memory, message 31 for the command 06 | an assertion after a second (inferred, `0x04050ebe`, `0x04050b00`) |
| message 0a for the command 1f | the start never comes, no limit: layer 1 stays at rest (played for 30 s) |
| message 00 for the command 1b | the task waits without a limit (played for 30 s) |
| `+0x23e` moving, or the message 04 | nothing is queued any more, no limit (played for 30 s) |
| levels in the ring at `+0x5c0` | the sweep goes round for 3 s and ends with nothing; radio resources stops layer 1 and tries again 3 s later (played) |
| message 05 for levels that are there | the sweep takes them all the same with the message 04, a little later; what comes while 29 of them wait is lost (played) |
| the byte and the frame of an access burst in the message 04 | with another number of the frame the phone stops (inferred, `0x0404840e`) |
| the level of the cell that a paging block came from | the bars stay as they were when the phone camped (played) |
| message 08, or a block, for a search | layer 1 waits; radio resources asks again after 1 s and then 9 s (played) |
| `+0xfda` other than 0x5a5a | 2.6 ms are lost at each wake (inferred, `0x400000c0`) |
| the answer at `+0xfe4` | after 30 ms the DSP counts as dead: an assertion's dump leaves its memory out (observed) |

Layer 1 has no timer of its own for a DSP that is silent. Where the phone gets on, it is T_P_RRC
that lost patience.

## What a DSP has to answer

Up to the search for a cell, in the order it is asked for, and what `dsp.py` does. With it layer 1 sweeps all 971
channels, reports them (0x1e13), gets the request to search (0x0c08) and queues frames of the kind 09.

1. **The upload**: while the ROM runs, each of the bits 0 to 2 of `+0x000` answered with the same bit of `+0x002`, and
   one interrupt for each piece that was taken. `dsp.py` keeps the program; `make mailbox` compares it with what the
   firmware sends. Nothing answers while the DSP is held in reset.
2. **Command 00: message 0f**, with a = 1, or 2 for a piece of memory. The first with b other than 0
   gives the version of the program. One for each command: 66 at the start. The pieces of the patch are kept too.
3. **Command 01: start the frames.** Every 4.6 ms move `+0x23e` on by one, unless it is at
   `+0x23c`; send the message 04 with the marks of a frame that has bit 15.
4. **Command 1f: message 0a** with a the frames that the sleep was to have, as its frame says at the
   place in the command's c, b those it had, and c the command's b. It comes at the very first start, as layer 1 breaks off the sleep that it began with.
5. **Command 02: stop the frames. Command 1b: message 00.** Both come before every start.
6. **Frames of the kind 0b**: for each channel that isn't 0xffff, the four from `+0x0c` on and
   those at `+0xeea`, a level at `+0x5c0`: channel, level, 0, 1. Then the message 05.
   A level is in sixteenths of a dB above -110 dBm; from 0x6f0 on a neighbour's stops the phone
   (`0x04055af2`).
7. The commands 1d, 27, 2f and 3b have to be taken from the ring; nothing waits for an answer.

Then the search itself, and the cell:

8. **Frames of the kind 09**: the message 08 with the cell's place, from the frame's `+0x14`, when nothing is there. When there is, a
   block of the type 1 and the message 01. The block says in which of the 13 frames the burst came, from 1, as the ARM works out the
   cell's time from that (`0x040491ec`), and at `+0x0e` how much later than here the cell's frames begin.
9. **Frames of the kind 02** with a type at `+0x02`: a block of that type after the fourth burst, or one that says that it came
   broken. A paging block has to name the SIMs of the frame's `+0x14` from bit 12 of `+0x0a` on, or it isn't counted (`0x04049c56`).
10. **A level for each channel in any frame**, that of the received one included. Layer 1 leaves its own cell out when it chooses
    what else to measure (`0x04055466`), so without it the signal's bars never change while the phone rests (played).
11. **Command 04**: take the block at `+0x240`. It goes out with the next four frames that send its kind.
12. **Frames of the kinds 06 to 08**: the message 04 with the mark 0x10, the burst's byte in b and the number of its frame in c and d.
    With another number than the one asked for the phone stops (`0x0404840e`).
13. **Commands 05 and 1e**: a cipher, which counts from the frame with bit 8 of `+0x02` on.
14. **Bit 15 of a frame's `+0x08`**: the message 03 with the level and the quality of the own channel, for the report to the
    network (`0x04048ab2`).

**Without a cell** (observed): every channel is as loud as noise, -105 dBm. The phone sweeps all channels three
times, searches 140 of them one after another, 87 ms for each, and rests for 3 s. Then it begins again. A whole
round takes 17.6 s. The screen says "No service" with a SIM card and "No SIM card" without, as it did before.

**What `dsp.py` can't answer** it says once in the log, in `unmodelled.log` and in the line `dsp:` of `report.txt`: a number
that isn't in the catalogue, and those that need the player and the recorder, a test loop, another codec than the full rate one
or the calibration's lists. The ARM hears
nothing then: no command has an answer that says so, and a message the ARM doesn't know stops the phone.
So would 06, and 19, whose function nothing sets.

## A cell

`dsp.py` hears what is in `Dsp.cells`, by channel; a run has none unless `--cell` asks for them. The top of the file says what a cell has.
The one of `cell.py` belongs to a whole network, which the phone registers with: [NETWORK.md](NETWORK.md). To it goes what the phone sends:
access bursts and blocks, each with the frame of its last burst as the cell counts them.

**No frame in time** (played, the session `late`). When a phone on a cell hasn't queued the next frame, the DSP can't wait, or
the phone's numbers would fall behind the cell's. So `dsp.py` sleeps for four frames and sends the message 1a in the last of them. Layer 1
drops what it queued meanwhile, adds 4 to its number and sends the command 01 with a = 1 (`0x0402e9d8`, `0x040548e8`), and the next paging
block is whole. When a second 1a comes with no message 04 that wants frames between them, the phone stops (seen with a
request that was 40 ms late; NV item 0x1f has how many it bears). In no run without such a delay did the ring run dry.

**One SIM's frames** (command 02 with less than 0xff). `dsp.py` makes empty frames of those in the ring that are for no other SIM. Layer 1
goes on with the marks of the others (`0x04051542`), so the marks have to stay. No run sends it, as this phone has one SIM.

## A call

Played, in the session `call` and in the runs of `make calls`; the network's side is in [NETWORK.md](NETWORK.md#a-call). An
ASSIGNMENT COMMAND sends layer 1 to a full rate traffic channel.

**The frames** (`0x0404cb6c`, `0x0404e0b2`). Of 26, 24 have the kind `04`: a burst each way of one of six blocks, with the type 2 at `+0x02`
and the kind 3 at `+0x06`. One has the kind `03` for the slow channel, and one is idle. Where those two are depends on the slot.
In the idle frame the phone reads a neighbour's synchronisation burst (`0a`), or searches one that it doesn't know yet: a frame of the kind
`0c`, and in the idle frames after it the kind `0d`. `dsp.py` answers these only when the burst comes. Without one layer 1 gives up by itself,
after some 13 of them (`0x04057fd2`).

**What a block is.** Speech stays with the DSP: the ARM hears nothing of it, neither that it came nor that it went. A message in its
place comes to the ARM as a block of the type 4. The other way layer 1 puts one at `+0x240` with the kind 3 when the DSP asks for it, by the
mark 4 in the third burst of each block (`0x0404a070`). It goes out with the next four frames, and all others have speech.

**The codec** is the mode at `+0x3e8`, which counts from a frame with bit 12 of `+0x08` on (`0x04057b18`): 1 the full rate one, 2 the better full rate
one, 4 and 5 AMR, 6 half rate, 7 and 8 no speech. `dsp.py` has the first. The network never asks for another.

**The commands** in the order they come:

| | |
|---|---|
| `37` with 1 | speech goes through the ARM from now on |
| `06` with 0, 0, 1 | off, whatever was before; the phone waits for the message 31 |
| `00` with 2, twice | 370 halfwords of settings for sound, at most 250 at a time |
| `0a` | the step of the volume, 5 at first |
| `2e`, `14` with 0 | a number of the sound's way, and that the microphone isn't muted |
| `07` with 1, 1, `06` with 1, 1 | speech each way |
| `0f` with 450, `12` | a tone of the phone's own: when it begins to ring there, but the call's window (`0x08021a4e`) stops all sounds when it opens, 2 ms later, so nobody hears it; and for 200 ms when a short message comes |
| `0b`, `12` | the two tones of a key; the network hears of it by a message |
| `14` with 1 | Mute |
| `07` with 0, `06` with 0, 0, `37` with 0 | the end |

**Speech goes through the ARM**, in pieces of 20 ms: 160 samples of 16 bits at 8 kHz, one each way. The DSP puts what the microphone hears at
`+0x836` and what the network says at `+0xab6`, and sends the message 14 twice for each piece. With every second one the ARM takes both
(`0x0405117a`, `0x04051198`), runs its voice library over them ([DECODERS.md](DECODERS.md#the-voice-of-a-call)), and puts them back at `+0x6f6` and `+0x976`,
with a count for each at `+0xbf6` and `+0xbfa`. So the coding, the channel and the sound's converters are the DSP's part, and echo, noise, gain
and volume the ARM's. In the runs every piece comes back before the next one, but for the first two, which have none before them.

What `dsp.py` makes up: that the messages come 10 ms apart, that a piece goes on 20 ms after it was given, and that a tone is mixed
in before the ARM's part.

## The sessions

`tests/sessions/` holds what goes by between the firmware and the DSP, for tests that have no dump. The top of
`tools/dspplay.py` has the format.

| File | |
|---|---|
| `silent.txt` | with a DSP that answers no table, 12 s: one command, and no answer |
| `search.txt` | the phone as it is, which finds nothing: the start, layer 1's own sweep, the one that radio resources asks for, and the first search |
| `cell.txt` | the made-up network and a card without a PIN: from the second sweep's report until the phone has registered and rests |
| `call.txt` | the same phone calls a number that is made up, one key is pressed, another cell gets loud enough to be heard, and the phone ends the call: from the way to the traffic channel to the way back |
| `late.txt` | the same phone at rest, whose request for more frames comes 28 ms late once |

There is nothing of the firmware's in them. The program, the patch and the tables show only as a number of
halfwords in a command, and gains are left out. The blocks and levels are ours, and speech isn't in it. The last three are of a phone with nothing of its owner.

## What is uncertain

- **How a real DSP behaves.** Everything it sends is known only from what the ARM does with it: the order
  and the time of its messages, whether it sends several at once, and what it puts into numbers that
  the ARM doesn't read.
- **Seven commands have no meaning here**: 09, 1a, 26, 27, 2e, 38 and 39 are known by who sends
  them and by their numbers, not by what the DSP does. Several belong to sound. None of them is waited for.
- **Three messages do nothing** (22 to 24), and two only become signals that layer 1 ignores
  (02 and 07). The phone never says what they are.
- **When a real DSP sends the message 1a.** What the phone does with one fits a DSP that found no frame ready, and four
  frames for each. That it happens then, and not at other times too, is inferred.
- **The quality in a received block.** The low byte of `+0x0a` is kept for each cell, and one that has any, among the strongest, is read again
  first (`0x04046b3c`). That of `+0x10` counts wrong bits (`0x04049aa8`). `dsp.py` leaves both 0: nothing is ever wrong.
- **The time in it**, `+0x0e`, is only used for a handover, which no run has (`0x040484a2`).
- **What a tone is like.** That the numbers of the command 0f are frequencies fits its 450, which is in use for that tone, and the table that
  `0x081f0a2a` takes them from with a time for each. How loud 0x800 and 0x1000 are is a guess: `dsp.py` takes them as the peak of a sample.
- **What the DSP does with the step of the volume.** The ARM's voice library changes its gain too, and that is what is heard here.
- **The halves of a sweep.** `dsp.py` gives the levels of a frame at once. A real DSP is
  likely to be a frame or two late, and layer 1 takes them with either message.
- **How long an answer takes.** The 2 ms for a table, 1 ms for a stop and 0.1 ms until a command is taken are made up.
  Nothing in the code says what a real DSP needs.
