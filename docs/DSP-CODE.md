# The DSP's program

The DSP of the SC6531E runs a program that the firmware brings along: 24,578 words of code and,
behind them, 50 tables. This is about its instruction set: which one it is, how that was measured,
the disassembler, and the processor module for Ghidra. What the DSP and the ARM say to each
other is in [DSP.md](DSP.md).

## In short

- The program is **CEVA TeakLite** code. All 17,317 instructions found by following it from the
  vectors are TeakLite's, and none is one that only TeakLite II or Teak has (observed). The same
  words in a wrong order have hundreds of those.
- That the DSP itself is a TeakLite is **inferred**. A TeakLite II runs the same code, so opcodes
  alone can't exclude it; what the program does with return addresses speaks against it (below).
- `tools/dspdis.py` disassembles the program. On all 65,536 first words, and at each word of the
  image, it says the same as another disassembler of the family, except where that takes words that
  the public list of the encodings leaves undefined.
- Ghidra 12.1.4 disassembles and decompiles the program with a processor module that
  `tools/dspghidra.py` makes from the same table ("In Ghidra"). It reads all 17,317 instructions as
  `tools/dspdis.py` does, and what they do agrees with another emulator of the family.
- The ROM that it calls isn't in the dump. [DSP-ROM.md](DSP-ROM.md) has what is known of it, the sum in the program's
  last two words, and how the ROM can be read.
- `make dspcode`, a part of `make test`, checks the two tables under "The program" against your dump.

## The variants

| | Has | Program addresses |
|---|---|---|
| `tl`: TeakLite | the instructions of the older Oak and its own | 16 bits |
| `tl2`: TeakLite II | those and more, for one multiplier | 18 bits or more |
| `teak`: Teak | those and more, for two multipliers | 18 bits |

CEVA calls TeakLite II compatible with TeakLite and Oak
[at assembly and binary levels](https://www.design-reuse.com/news/202508651-ceva-teaklite-ii-boosts-performance-and-functionality-of-ceva-s-most-deployed-dsp-core/).
So the question isn't whether the program is valid as one of them: TeakLite code is valid as all
three. It is whether it has anything that TeakLite lacks.

[teak-instructions.csv](teak-instructions.csv) has a set for each instruction:

| Set | Rows | |
|---|---:|---|
| `tl` | 136 | every variant has it |
| `old` | 3 | a move or test of `a0` or `a1` whose place the later variants give to another instruction |
| `ext` | 179 | TeakLite II or Teak |
| `dual` | 133 | needs the second multiplier: its factors, its product or its shifter |

Which instructions TeakLite lacks is from the public list ("Sources"). That list doesn't tell
TeakLite II from Teak. The line between `ext` and `dual` is ours: CEVA says that TeakLite II has
[one multiplier and Teak two](https://www.sec.gov/Archives/edgar/data/1173489/000136231008001431/c72693e10vk.htm).
Nothing below depends on it, as the program has none of either.

## The program

The program was followed from the six vectors, at 0, 2, 4, 6, 0xe and 0x16: jumps, calls, returns
and the ends of blocks that repeat. That alone reaches an eighth of it: most functions are called
through tables or by the DSP's ROM (inferred). So it was then followed from the first word that isn't 0
behind each jump and each return, where the next function has to start, until nothing was new.

"No instruction" counts the paths that run into a word that is none, "inside another" the
instructions that start in the second word of another one.

| | instructions | words | no instruction | inside another | tl | old | ext | dual |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `tl`, from the vectors | 2,163 | 2,955 | 0 | 0 | 2,163 | 0 | 0 | 0 |
| `tl`, and behind each end | 17,317 | 22,276 | 0 | 0 | 17,317 | 0 | 0 | 0 |
| `tl2`, from the vectors | 2,163 | 2,955 | 0 | 0 | 2,163 | 0 | 0 | 0 |
| `tl2`, and behind each end | 17,317 | 22,276 | 0 | 0 | 17,317 | 0 | 0 | 0 |
| `teak`, from the vectors | 2,163 | 2,955 | 0 | 0 | 2,163 | 0 | 0 | 0 |
| `teak`, and behind each end | 17,317 | 22,276 | 0 | 0 | 17,317 | 0 | 0 | 0 |

All three columns of numbers are the same for each variant, because the program has nothing that
they disagree on.

| | count |
|---|---:|
| words of the program | 24,578 |
| of them 0 and not reached | 1,980 |
| others that aren't reached | 322 |
| of these from 0x20 to 0x14f | 298 |
| places that a path starts from, vectors included | 283 |
| rows of the instruction table in use | 97 |
| jumps to places in the program | 1,054 |
| calls of places in the program | 348 |
| functions called in the program | 75 |
| jumps and calls out of the program | 136 |
| places they go to, 0x60c1 to 0xfbc2 | 131 |
| jumps to an address in a register | 203 |
| return addresses pushed as one word before a jump | 223 |
| block repeats | 114 |
| of them with an end that is no last word of an instruction | 0 |
| with an end in the second word of one | 10 |
| reads or writes of `[r7+1]` in functions with a frame | 0 |
| of `[r7+2]` | 12 |

What isn't reached: 298 words are tables right behind the first call, and the other 24 stand behind
calls that don't return. Two words that count as instructions, 0x5ffe and 0x5fff, look like data at
the end of the program. The path there leaves it for 0x6000.

## The controls

A count of 0 only means something if a wrong answer would give another one. So the same was done
with the same words in two wrong orders: the two bytes of each word swapped, and the words shuffled
20 times. For the shuffled ones it is the mean, with the least and the most.

First, how much each variant leaves undefined at all:

| | `tl` | `tl2` | `teak` |
|---|---:|---:|---:|
| first words that are no instruction, of 65,536 | 7,954 | 3,567 | 1,167 |

Then all words, one after another, tables included, and how many of them are no instruction:

| | `tl` | `tl2` | `teak` |
|---|---:|---:|---:|
| one after another, as it is | 24 | 20 | 0 |
| one after another, bytes swapped | 1,879 | 777 | 282 |
| one after another, shuffled | 924 (904 to 955) | 186 (179 to 194) | 43 (36 to 47) |

This is the test that misleads. Teak comes out best here with 0, but it also takes almost anything:
of the shuffled words it refuses 43. And the 24 that TeakLite refuses are all in the table from 0x51
to 0x79, which isn't code.

Last, the code followed from the same places:

| | `tl`: instructions | `tl`: paths that fail | `tl2`: instructions | `tl2`: paths that fail | `teak`: instructions | `teak`: paths that fail | `teak`: not in TeakLite |
|---|---:|---:|---:|---:|---:|---:|---:|
| followed from 1,642 places, as it is | 17,317 | 0 | 17,317 | 0 | 17,317 | 0 | 0 |
| followed from 1,642 places, bytes swapped | 12,791 | 768 | 16,237 | 451 | 18,882 | 204 | 737 |
| followed from 1,642 places, shuffled | 10,777 (10,531 to 11,140) | 513 (487 to 546) | 13,931 (13,503 to 14,358) | 130 (113 to 143) | 14,871 (14,385 to 15,204) | 31 (23 to 38) | 561 (531 to 590) |

As it is, TeakLite, which refuses the most, fails nowhere, and in a wrong order it fails hundreds of
times. The last column is what settles the variant: read as Teak, 3.8 % of the instructions in
shuffled words are ones that TeakLite lacks. In the program it is none of 17,317. The byte order is
settled by the same table: the low byte of a word comes first.

`measure` prints all of these tables; `make dspcode` leaves out the controls, which take most of the time.

## What else speaks for TeakLite

- **Return addresses have one word** (observed in the code). 223 times the program
  makes a call by pushing the address to return to as one 16-bit word and then loading `pc`, mostly
  from a register. And functions that begin with `push r7` and `mov sp, r7` find what their caller
  pushed last at `[r7+2]`, so between it and the old `r7` there is one word. The DSP of the Nintendo
  DSi, a later variant with 18-bit addresses, always pushes two words (GBATEK, and teakra emulates it
  so). A TeakLite II would have to do otherwise to run this program.
- **Interrupts save the accumulators the old way** (observed in the code): the upper and the lower
  half, and the four bits above only through `st0` and `st1`. The later variants have an instruction
  that pushes those four bits.
- **The address space.** A TeakLite addresses
  [256 KB](https://www.bdti.com/InsideDSP/2005/01/24/Ceva), 64K words of program and 64K of data
  (the split is inferred), and all targets are below 0xfbc3. TeakLite II was made for more.
- **The maker.** A press release of December 2003 says that Spreadtrum's GSM chip SC6600 has a
  [CEVA TeakLite](https://www.design-reuse.com/news/6818/spreadtrum-commences-shipments-gsm-gprs-chip-powered-ceva-teaklite-dsp-core-chinese-market.html).
  No public source was found that names the DSP of the SC6531E.

## What stays uncertain

- The core. The program is TeakLite code; the chip could have a core that also runs other code. The
  ROM of the DSP, which isn't in the image, could tell more.
- Whether the code would also run on an Oak: the public list doesn't say what TeakLite added to it.
- That each place reached by going on behind an end is code. The controls show that wrong code
  would have failed, not that each of the 283 places is right.
- 203 jumps take their address from a register. Where they go isn't followed.
- What `ext0` to `ext3` and the user bits do in this chip.
- What the instructions do, where [teak-effects.csv](teak-effects.csv) says inferred: that wasn't
  measured on any chip of the family. None of it was measured on this one.

## The disassembler

```
.venv/bin/python -I tools/dspdis.py list OUT.txt        a listing: code, and all else as data
.venv/bin/python -I tools/dspdis.py targets OUT.csv     every jump, call and block, and its target
.venv/bin/python -I tools/dspdis.py measure             the tables of this page (20 seconds)
```

They take the program from the flash of your dump, or a file of it as the last argument. A listing
is firmware: keep it out of git. Addresses count words.

For more than that, `dspdis.Code(words, starts, variant)` follows a program and has its instructions
(`found`), who goes to a place and how (`sources`), targets outside of the image (`outside`), jumps
through a register (`computed`), the calls made with a pushed address (`pushed`) and the blocks
(`blocks`). `teak.decode(words, at, "tl")` gives one instruction, with its fields as numbers
(`values`) and its target.

How the program goes on, where that isn't plain:

- `push ADDRESS` right before a jump is a call that returns to ADDRESS.
- What is behind a call is followed only once something in the function returns. The first call never
  does, and has tables behind it.
- The end of a block repeat is its last **word**: ten of them name the second word of an instruction.
- 131 targets, from 0x60c1 to 0xfbc2, are outside of the image: the DSP's ROM, or what is loaded
  later (inferred).

## The instruction table

[teak-instructions.csv](teak-instructions.csv) has 451 rows, one for each form of an instruction,
and [teak-operands.csv](teak-operands.csv) the kinds of their operands.

| Column | |
|---|---|
| `set` | see "The variants" |
| `pattern` | the 16 bits of the first word: 0 or 1, a letter for each bit of a field, `-` for a bit that doesn't count |
| `second` | the kind of the second word, if there is one; it is the field `w` |
| `fields` | the kind of each field, as `letter:kind` |
| `except` | values of the fields that belong to another instruction |
| `name`, `operands` | what is written; `{x}` is a field, `{far}` the address of `h` and `w` together |
| `flow` | where it goes on: `jump`, `call`, `return`, `return+2` (after two more words), `block`, `trap`, or `pc=x` if it is a jump when the field `x` is `pc` |

Of the kinds, `values` has what each number means, with `?` for one that is reserved, or `number`,
`signed` or `flags:`; `extended` has the values that TeakLite lacks. `tools/teak.py` refuses the
table if two rows of a variant take the same word.

### Sources

The encodings are from the list "DSi Teak" in Martin Korth's
[GBATEK](https://problemkaputt.de/gbatek.htm), read in the [mirror](https://github.com/mgba-emu/gbatek)
of the mGBA project, which also says for each whether TeakLite has it. Its label for the others is
"TL2"; the author of [teakra](https://github.com/wwylele/teakra) argues that these are Teak's. Names
and notation of the operands are ours, close to both.

### How it was checked

- **Against teakra** (MIT licence, commit `3d697a1`), text by text, after bringing both to one
  notation:

  | | the same | undefined in both | undefined here only | another meaning |
  |---|---:|---:|---:|---:|
  | each first word, 65,536 | 64,369 | 141 | 1,026 | 0 |
  | each word of the image, tables included, 26,334 | 26,252 | 25 | 57 | 0 |

  The 1,026 are products and squares that go to no accumulator, but have the bit set that would
  choose one. GBATEK has them as undefined. None is in code that was followed.
- **teakra by itself**, one instruction after another with its own lengths, finds none that is
  invalid among 19,612 in the program. With the bytes swapped it finds 130, and in shuffled words 11
  (7 to 13). It takes Teak's instructions as well, so its count alone says little about the variant.
- **Against GBATEK's entries**, its label and the number of words for all 65,536 first words: no
  contradiction.
- **A random tenth**: 46 of the 451 rows were derived again from the list by reading. All were right.
- `tests/test_dspdis.py` has made-up programs and needs no dump.

teakra isn't in this repository. To repeat the comparison, get it somewhere else and build
`tools/teakra_dump.cpp` against it, as that file says; `tools/teakra_check.py` compares.

## In Ghidra

```
export GHIDRA_HOME=...                                          Ghidra 12.1.4
.venv/bin/python -I tools/dspghidra.py import                   the project out/dsp/dsp.gpr
.venv/bin/python -I tools/dspghidra.py decompile OUT.c          all of its functions
.venv/bin/python -I tools/dspghidra.py install                  the module for Ghidra's window
make dspghidra                                                  the checks below
```

`import` makes a project of its own, with the program of your dump and nothing of the ARM's. The module is an
extension: `import` puts it into a settings folder under `out/`, `install` into yours, where the window finds
it as `TeakLite:LE:16:default` from its next start. Neither writes into Ghidra's own folder. The project, a
listing and decompiled code are firmware: keep them out of git.

### What is made from what

| | |
|---|---|
| [teak-instructions.csv](teak-instructions.csv), [teak-operands.csv](teak-operands.csv) | every encoding, text and target |
| [teak-effects.csv](teak-effects.csv) | what each instruction does, a line of SLEIGH for each of the 139 rows that a TeakLite has, and what that rests on |
| `tools/teaklite/teaklite.sinc` | the registers, and the arithmetic that the effects name |
| `tools/teaklite/teaklite.pspec`, `.cspec` | what the decompiler assumes (below) |
| `tools/teaksleigh.py` | makes the specification of them: 479 constructors |
| `tools/ghidra/Teak.java` | follows the code in Ghidra, by the rules of `tools/dspdis.py`, and makes the functions |

There are two memories, `code` and `data`, with 64K words each. `outside` is an empty block behind the image,
with a function for each of the 131 places there that something goes to.

- **Accumulators** are kept with their sign in 40 bits, though they have 36. What goes above 36 bits isn't cut
  off; rotations and the logical shift to the right do end at bit 35.
- **`rep` and `bkrep`** mark the instruction that jumps back: the one behind `rep`, and the last one of the
  block. A repeated `nop` does nothing.
- **A jump by loading `pc` behind a `push` of a constant** is a call. All 223 are. That it returns to the
  constant, and not always right behind the jump, is set by `Teak.java`.
- **The words behind `retd` and `retid`** are delay slots. The program has neither.

### What the effects rest on

| | rows | in use | instructions of the program |
|---|---:|---:|---:|
| observed: measured on the DSP of a 3DS | 92 | 69 | 11,808 |
| inferred | 46 | 28 | 5,509 |
| missing | 1 | 0 | 0 |

"Observed" is teakra's: its author ran random cases of these instructions on a 3DS, whose DSP is a later
variant that runs TeakLite code, and compared the results with teakra's interpreter. We didn't repeat that,
and nothing was run on this phone's DSP. "Inferred" is what teakra or the public list says without such a
case, or what the program shows:

- **Jumps, calls, returns, the stack, `rep`, `bkrep`, `break`, `cntx`, `banke` and interrupts** can't be
  tested one by one on a chip that way. An address on the stack has one word here ("What else speaks for
  TeakLite").
- **Products of two words of memory** and `pop`, `push`, `movp`, `movd`: their parts are measured in other
  rows.
- **36 bits** are from the public list. teakra has 40, as the later variants do.
- **`dvm`, `ext0` to `ext3`** are registers that only keep what they are given.

Missing is `movr` with an address from `ar0` or `ar1`, which a TeakLite lacks. So are the few operands that no
source describes: `a0`, `a1` or `pc` changed by `set`, `rst`, `addv` and their like, and `a0`, `a1` or `p0h`
with `addh`, `subl`, `msu` and theirs. The program has none of these. In Ghidra they show as
`undefined_effect()`.

### What the decompiler assumes

- **The modes** (observed in the code): stores don't saturate, page 0, no shift of the product, arithmetic
  shifts, no address that wraps, no block around the function. The code of the interrupts sets just these
  before it goes on, and so does the start of the program. Four places set something else, which the
  decompiler sees in the function that does so, but not in those it calls: page 6 from 0x1da to 0x238, twice
  the product from 0x273 to 0x279 and from 0x621 on, and `r4` and `r5` in a ring from 0x54ca to 0x550e. The
  function at 0x60f, with 0x621 in it, doesn't set the product back. What it calls in the image, 0x64d, has no
  products. For a range with other modes, set the registers in Ghidra ("Set Register Values").
- **Calls** (inferred from what callers load and functions save): `a0`, `a1`, `b0`, `b1`, then the stack; the
  result in `a0`; `r2` and the accumulators are lost, `r0`, `r1`, `r3` to `r5`, `r7`, `y0` and `sv` kept. A
  function that ends with `rets` takes its arguments off the stack, which the decompiler knows if it sees
  which function it is, but not for a call through a table.

### How it was checked

- **The program**: `dspghidra.py check` has Ghidra follow it by itself and compares with `tools/dspdis.py`.
  All 17,317 instructions are at the same places with the same text, length and next address, none is invalid,
  and all 1,652 targets are the same: 1,538 of jumps and calls and 114 of blocks. "The same text" is up to
  zeros in front of a number and the space behind a comma, which Ghidra leaves out.
- **The table**: `dspghidra.py words` does so for all 65,536 first words: 57,582 instructions, 7,954 that are
  none, no difference. It needs no dump.
- **The effects**: `tools/teak_effects.py` runs made-up instructions with random registers, flags and memory
  in Ghidra's emulator and in teakra's interpreter, and compares every register, flag and written word:

  | | cases | the same | teakra stops | above 36 bits | no effect here | different |
  |---|---:|---:|---:|---:|---:|---:|
  | teakra as it is, the module with 40 bits | 16,180 | 15,532 | 608 | | 40 | 0 |
  | teakra changed to 36 bits and one word for an address, the module as it is | 16,630 | 15,845 | 627 | 118 | 40 | 0 |

  138 of the 139 rows came out the same, all but the missing one. What teakra can't do, such as `mov` to `pc`,
  `trap`, `retd` and `dvm`, is among them as examples worked out by hand. Six faults put into the effects on
  purpose all showed. `[0x1234]` as an operand and what an instruction says of a later one need help in
  Ghidra's emulator, which `tools/ghidra/TeakEffects.java` gives. In the project `Teak.java` sets the second
  for each instruction.
- **A random tenth** of the effects, 10 of the 97 rows in use and 5 of the others, was derived again from
  teakra's code and the public list. All were right.
- `tests/test_teaksleigh.py` has what can be tested without Ghidra: that each first word has just the one
  constructor of its own row, for one.

For the effects teakra has to be somewhere outside of this repository, at the commit above: `make dspeffects
TEAKRA=...`.

### What the decompiler makes of it

All 343 functions come out: those that are called or a vector, and those that start behind the end of another
one, some of which may be parts of one. 911 words of data memory have a label where the code names them.
Loops, tables, stack buffers and arguments are there to read. What to know when reading:

- `int5` is an accumulator. Most of them hold 16 bits, and a halved or rounded product shows as shifts.
- `while (true) { ...; if (n == 0) break; n--; }` is a block: it runs once more than its count says.
- A number such as `0x40a5` stored on the stack before a call is the address to return to. It shows where the
  function called takes its arguments off the stack and Ghidra doesn't know which function it is.
- The function at 0x5ffe runs out of the image: that is the data at the end.
- 66 functions have code removed that can't run: the other half of a shift by a known number, for the most
  part (inferred).
