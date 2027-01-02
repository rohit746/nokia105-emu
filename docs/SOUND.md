# How a sound gets to the codec (SC6531E / MOCOR)

What lies between an application that wants a sound and the codec of the Nokia 105 (TA-1423, SC6531E).
What a file's bytes mean is in [DECODERS.md](DECODERS.md), the codec's registers are in
[HARDWARE.md](HARDWARE.md#sound), and what sounds when is in [DRIVERS.md](DRIVERS.md#from-an-application-to-the-audio-driver).
The ledger has a row for each function (`symbols/sound.csv`, `player.csv`, `audio.csv`). All of this is read from the
code (**inferred**) unless it says otherwise.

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
| +0x10, +0x14 | before going on, and after a pause | +0x30 to +0x38 | no player has one that does anything |
| +0x18 | play | +0x3c | read the head of the file |
| +0x1c | stop | +0x40 | how far it is |
| +0x20 | pause | +0x44, +0x48 | the rate, and a new one |
| +0x24 | go on | +0x4c | go to a time |

**Requests.** An application doesn't call T_AUDIO but one of the functions from `0x081edb90` on. Each sends a signal and waits
until T_AUDIO has done it: 0xa63e opens a file, 0xa641 memory, 0xa64d what needs neither, 0xa647 and 0xa64a a recording, 0xa601
starts, 0xa604 stops, 0xa607 pauses, 0xa60a goes on, 0xa625 closes, 0xa65c changes the device. One of them has a fault: `0x081ee1a6` waits for the answer
before it sends its signal, so its caller would hang. The audio service has a command for it, and what it asks for does nothing in any player.

**What may play together** (`0x081ed94c`). There are 20 types of players and five classes, and a class has a function that
decides about its types: in one only one may play at a time (`0x081e96b0`), in the others those with the same mark
may (`0x081e9628`), or those whose mark is 0 (`0x081e96f6`). A sound that is refused isn't started, and nothing is stopped for it:
making room is the audio service's work.
