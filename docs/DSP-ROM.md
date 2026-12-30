# The DSP's mask ROM

The DSP's program calls 131 places that it doesn't bring along ([DSP-CODE.md](DSP-CODE.md)). They are in a ROM
in the chip, which no dump has. This is what is known of it from outside, how it can be read, and what is ready
for that. **Nothing here has run on a phone.** Each step on it needs its owner's yes ("What the owner does").

## In short

- **The way to do it**: a DSP program of ours, sent by the ARM in download mode the way the firmware sends its own,
  copies the ROM to the memory that both share, and the ARM keeps it in RAM for the USB loader. It is
  written, and brings a made-up ROM home without an error in the emulator.
- The ROM has **four banks**, which the DSP's program chooses with a register (observed in the code). A plain read
  of its addresses would bring one. So the ARM's windows onto the DSP can't be the whole way, even if they reach the ROM.
- The last two words of the firmware's program are the **sum of all words before** (observed). Ours has one too, so
  a ROM that checks it is content. Nothing on the ARM's side would show a refusal.
- All of it happens in RAM. Taking the battery out brings the phone back as it was.
- What could still stop it: that the chip doesn't let a program read the ROM as data. Nothing seen from outside says so,
  and nothing rules it out.

"Observed" is what the firmware's code or a run in the emulator shows, "inferred" what follows from that. Addresses
with "DSP" before them are places in the DSP's program, in words.

## What is known of the ROM

The ARM sends 24,578 words, the DSP's memory for programs ends at `0x6000`, and program addresses have 16 bits.
So the ROM is seen from `0x6000` to `0xffff`, 40,960 words, and calls go to nearly all of it (observed).

**Banks** (observed in the code; what the register does is inferred). Before many calls the program changes the lowest two
bits of `0xbf29` in its data memory, waits four cycles, calls, and writes the old value back. The interrupts
clear those bits first (DSP `0x0a82`, `0x0f8b`), and the scheduler sets them by the number of the task (DSP `0x4ba5` to
`0x4bdf`). All of that makes sense if they choose which part of a larger ROM shows. By the bank that is chosen right before:

| Bank chosen right before | Jumps and calls | Places | Lowest | Highest |
|---|---:|---:|---:|---:|
| 0 | 4 | 4 | `0x6a68` | `0xea36` |
| 1 | 7 | 7 | `0x64ef` | `0xf5f8` |
| 2 | 26 | 26 | `0x9ee3` | `0xf805` |
| 3 | 47 | 47 | `0xb852` | `0xfbc2` |
| none | 52 | 47 | `0x60c1` | `0xf108` |

"None" are calls that go to whatever bank the caller runs with. If all 40,960 words change with the bank, the ROM has
163,840 words, 320 KB; less if a part is the same in all four. The read will show which.

**Tables for data.** Bits 13 and 14 of `0xbf23` are switched in the same way, and with bit 13 set the program
reads tables between `0x9400` and `0x9dff` of its data memory (DSP `0x0793`, `0x2eba`, `0x353d`). It clears `0x0000` to `0x3fff` and
`0xe000` to `0xffff` when it starts (DSP `0x02d3` to `0x02e4`), which are its RAM. So there is a data ROM somewhere between `0x4000`
and `0xa7ff` (inferred). It is read along with the rest.

**From the program itself:**

| | |
|---|---:|
| words the firmware sends | 24,578 |
| the words at `0x5ffe` and `0x5fff` are the sum of all before | yes |
| words in the tables from 0x20 on that are addresses above the program | 298 of 298 |
| different ones | 114 |
| functions called in the program | 75 |
| of them begin with a `push` | 70 |
| with `push r7` and `mov sp, r7` | 57 |
| `movp`, which reads program memory as data | 1 |

`make dsprom`, a part of `make test`, checks both tables against your dump.

**The low half of `0x8b0001a0`** is `0xa800` (`0x04009820`), and that is where the DSP has the shared memory in its data
memory: it leaves its messages for the ARM's FIQ at `0xaff8` to `0xaffa` (DSP `0x15d8` to `0x15de`), which are the words
at `+0xff0` that `0x04009934` reads. [DSP.md](DSP.md) takes that half for the place where the DSP starts. It may be this one instead
(inferred). For the way below it doesn't matter, as it writes what the firmware writes.

## The routes

| | Reaches the ROM | Rests on |
|---|---|---|
| 1. The ARM's windows | not known; at best one bank | the firmware has no window for a ROM |
| 2. The USB loader alone | no more than 1 | it reads and writes any address of the ARM's |
| 3. **A DSP program of ours** | all four banks, if `movp` may read them | the upload as the firmware does it |
| 4. The DSP's own memory dump | one bank | needs the firmware's program in the DSP |

### 1. The ARM's windows

The firmware knows three, one right behind the other (observed: the addresses and sizes; inferred: what they show):

| ARM address | Bytes | What | Used by |
|---|---:|---|---|
| `0x40019000` | 0x2000 | a part of the DSP's RAM, for sound | `0x040674b4`, `0x08244a8e` |
| `0x4001b000` | 0x8000 | as many words as the DSP's RAM from `0x0000` to `0x3fff` | the first entry of the table that `0x00020d20` gives, for a dump after an assertion |
| `0x40023000` | 0xc000 | as many words as the memory for its program | the second entry, which nothing uses: `0x00020d20` says that there is one |

- **How they open** (observed). `0x00011068` sets bits 18 to 21 of `0x8b0001a0` for the dump, and `0x0001107a` leaves 18 and 19 set
  and clears 20 and 21. The sound needs bit 19 only (`0x0001dc3a`). The first stage sets all four (`0x00004730`), and `0x0001119c`
  clears 19 to 21 before the DSP starts. So 20 and 21 belong to the two larger windows and 18, which stays set, to the shared
  memory (inferred).
- **In which state of the DSP.** The firmware opens them while the DSP runs: for sound with interrupts off, and
  after an assertion. Whether they also work while it is held in reset isn't known.
- **The ROM.** No code of the firmware is known to read it, and the table ends with the program's RAM. It might show behind that,
  from `0x4002f000` on, but no code says so. And the register for the banks is the DSP's: the ARM would see one
  bank unless a program in the DSP changes it.

So this route can't be called impossible, but alone it can't bring the whole ROM. It would need a third session
that reads addresses nobody is known to have read. It isn't prepared, as route 3 doesn't need it.

### 2. The USB loader

[DUMPING.md](DUMPING.md) uses the custom FDL of spreadtrum_flash. From its source, and the program that was built from it:

- It **reads any address** of the ARM's (command 6). It turned the MMU and the caches off, so those are
  physical ones. Where address and length are multiples of 4 it reads by 32 bits, otherwise by bytes. It has no
  handler for a fault, so a wrong address most likely hangs it until the battery is out (inferred).
- It **writes any address** too, by 32 bits as well: into RAM and registers. `write_word` of `spd_dump` could so open the windows.
  Only from `0x10000000` to `0x10ffffff` it takes a write for one to the **flash**. That is the one danger in it, see
  "Risks".
- It can **run** what it wrote, and goes on when that returns.

It sees what the ARM sees, so for the ROM it is no way of its own. It is the carrier for route 3. The shared memory wants 16 bits
at a time (`0x0001ac58`), which the loader doesn't do, so the upload is done by a small program on the ARM.

### 3. A DSP program of ours

**Can it read the ROM?** The TeakLite has two instructions that read program memory as data: `movp [code:a0l], REGISTER` and
`movp [code:rN], [rM]` ([teak-instructions.csv](teak-instructions.csv)). The firmware's program has the first in a function of its own (DSP `0x0492`), so
they work in this chip, at least for its RAM (observed that it is there; inferred that it works). RAM and ROM are one address space, and
a jump goes to either. That the chip would let the DSP run the ROM but not read it is possible. Nothing points to it.

**Does the ROM check what it is given?** What the ARM does speaks against it (observed, `0x0400975e`, `0x04009644`): a piece is a place, a size and
words, without a sum. No answer means "refused". After the last piece the ARM writes 8 and waits for nothing: it holds the DSP
in reset at once and starts it again at the program in RAM (`0x0400989a`). A check at the end would come too late.
But the program itself has the sum of its first 24,574 words in its last two, the upper half first. The program never names those
places, so the ROM may look at them, perhaps later (inferred). Ours is as long as the firmware's and has its sum.
No signature was found: the ARM sends nothing beside the words, and the two behind the sum are 0.

**What is ready:**

| | |
|---|---|
| `tools/romcopy/dsp.teak` | the DSP's side, 96 words: waits for a question, sets the banks, copies up to 512 words with `movp`, or `mov` for data, and sums them up |
| `tools/romcopy/arm.c` | the ARM's side, 2.4 KB: starts the DSP's ROM, sends the program, asks for block after block, checks the sums, and returns |
| `tools/dsprom.py` | builds both, tries them, prints the commands, and judges the reads |
| `tools/teakrun.py` | the assembler, made of our own tables, and a core that runs such programs |

It copies 294,912 words: our own program out of the DSP's RAM, to see that `movp` reads what it should; the four banks
from `0x6000` to `0xffff`; and the data memory from `0x4000` to `0xa7ff` with each value of the two bits.

**How it was tried** (all without a phone):

- `dsprom.py try` runs the very bytes for the phone, on an emulated ARM, against a chip with a made-up ROM. The upload is taken by
  `dsp.py`, which takes the firmware's too. All words come back right. It fails if anything else is
  touched than the shared memory, the five registers below and the RAM for the result, or with another width of access. `build` does the same before
  it writes the file.
- `dsprom.py ghidra` runs the DSP's side in Ghidra's emulator, which rests on [teak-effects.csv](teak-effects.csv): the same answers to 9
  questions, 1,543 words, with all banks.
- The writes to the DSP's registers and to the first word of the shared memory were recorded, for the firmware in the
  emulator and for `arm.c`: the same values in the same order. Ours sets bit 18 and clears 19 to 21 of the control word itself, as the
  first stage doesn't run in download mode, and it clears the shared memory once more before our program starts.
- `tests/test_dsprom.py` has a DSP that doesn't answer, a block that arrives wrong, a DSP that starts anew, and reads that
  only look good.

**What the emulator can't show**: how the real ROM takes the upload, `movp` on the real ROM, whether the DSP has its clock in download mode, and how long
it all takes. For the clock: the firmware switches on nothing that is known to be the DSP's, but
`0x00010e88` sets bits in `0x205000b4` and `0x205000c4` whose meaning is unknown. The first session reads both.

### 4. The DSP's own memory dump

After an assertion the firmware has the DSP copy memory for it (observed, `0x00014b5c`): it writes an address to `+0xfe2` and
0x400 to `+0xfee`, clears `+0xfe4` and waits until that isn't 0. It does so 24 times from address 0 on: 24,576 words, exactly the memory for
programs. The code that answers isn't in the program, so it is in the ROM (inferred), and so the ROM itself can most likely read
program memory for any address of 16 bits. That also speaks for `movp`. But it needs the firmware's program in the DSP and
gives no choice of the bank. It is what to try if route 3 gets no further than its start.

## What a good read looks like

`dsprom.py judge READ READ` says which of these fails:

1. **Two reads are the same**, word for word, the second after the battery was out.
2. Each is whole: `arm.c` checked two sums for each block, and the DSP started once.
3. Our own program reads back as it was sent. If not, `movp` reads something else, and the rest means nothing.
4. No bank is one word all over. A ROM that may not be read would look so.
5. The 84 places that the program calls in a known bank have code. Of the functions in the program 57 of 75 begin with
   `push r7` and `mov sp, r7`, so in the ROM at least a third should, and what follows from there may have hardly any word that is
   no instruction. In shuffled words hundreds of paths fail ([DSP-CODE.md](DSP-CODE.md), "The controls").

It also says where two banks are the same. That answers how large the ROM is.

Two reads that are the same but fail 3, 4 or 5 are no proof of anything.

## What the owner does

A read is a part of the chip: keep it out of git, like the dump. `FOLDER` is a folder outside of this repository. `spd_dump` and
`nor_fdl1.bin` are those of [DUMPING.md](DUMPING.md), unchanged.

**Without the phone.** `.venv/bin/python -I tools/dsprom.py build FOLDER/romcopy.bin` builds and tries. `dsprom.py commands FOLDER` prints
the two commands below, ready to paste. Don't type them: see "Risks".

**First session: needs a yes.** Runs only the loader that made the dump.

1. Battery out for ten seconds and in again. Start the first command, hold `*` and plug in the cable.
2. The boot ROM takes the loader into the internal RAM and starts it.
3. It reads six registers, four bytes each: the DSP's control and clock words, the resets, the clocks and the two words above.
4. It writes `romcopy.bin` to the RAM at `0x14000000` and reads it back. **It doesn't run it.**
5. Battery out. `cmp FOLDER/romcopy.bin FOLDER/back.bin` has to say nothing. If it does say something, stop here.

This shows that the RAM works in download mode. The registers only matter if the second session fails.

**Second session: needs a yes of its own.** Runs our code on the ARM and on the DSP.

1. The same start, with the second command.
2. The loader puts `romcopy.bin` into RAM and calls it. That holds the DSP in reset, clears the shared memory, sets the DSP's clock and
   control words as the firmware does at each start, and lets the DSP's ROM run.
3. It sends our program, resets the DSP and lets the program run.
4. The program copies the memories, and the ARM puts them into RAM from `0x14100000` on. It should take a few seconds (inferred). Every wait ends by itself.
5. The DSP goes back into reset, the control and clock words get their old values, and the loader goes on.
6. The computer reads the result, and all of it is done a second time.
7. Battery out for ten seconds.

**Third session: the second one again**, into another folder, so that a yes for the second should name both.

**Then** `.venv/bin/python -I tools/dsprom.py judge FOLDER/read1.bin OTHER/read1.bin`.

What `arm.c` writes: `0x8b001068` and `0x8b002068` (bit 16, the DSP's reset), `0x8b0001a0`, `0x8b0001c0`, `0x8b000160` (bits 2 and 3), the shared
memory at `0x30000000`, and the RAM of the result. Nothing of the radio, the battery or the PMIC.

## Risks

| | How likely | What then |
|---|---|---|
| The loader or our program hangs | possible | battery out; nothing is kept |
| **A wrong address in a command writes to the flash** | only by hand | the loader writes to the flash for `0x10000000` to `0x10ffffff`, one digit from our `0x14000000`. So the commands are printed and not typed, `dsprom.py` refuses one that would, and `arm.c` has no address of the flash or its controller |
| Other commands of `spd_dump` | only by hand | `erase_flash`, `write_data` to other places, `write_word` and the like aren't in these commands. Don't add any |
| The DSP does something to the radio | very unlikely | our program touches none of its registers but the two for the banks |
| Damage to the chip | none known | the registers get the values that they get at every start of the phone |

A copy of the flash from before exists: the dump itself. The restore path was never tested, so nothing may write there.

## If it doesn't work

`judge` names the step. Each change is a new build, and a new yes.

| What fails | Likely | Next |
|---|---|---|
| the shared memory doesn't keep what the ARM writes | the DSP's side has no clock, or bit 18 is something else | set `0x205000b4` and `0x205000c4` as `0x00010e88` does |
| the DSP's ROM doesn't answer | the same | the same |
| a piece isn't taken | the upload wants something that the emulator doesn't know | compare with the words at `0x30000000` |
| our program doesn't start | the ROM did check it, or the DSP starts elsewhere | put the program into `0x40023000` directly, through the window |
| our program doesn't read back | `movp` reads other addresses, or has to be `movp [code:a0l], REGISTER` | the other form |
| a bank is one word all over | the ROM is kept from being read as data | route 4, which has the ROM read itself |
| the banks are all the same | the register isn't for the banks, or takes longer | a longer wait |

If route 4 also brings one word all over, the ROM can't be read by software that is known here, and the radio stays
modelled from the ARM's side.
