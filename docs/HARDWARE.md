# SC6531E hardware notes

What the emulator models, as worked out from the Nokia 105 TA-1423
firmware (`MOCOR_20C_6531E_W23.19.4`). Addresses in the firmware are
written as `flash 0x…` (raw flash image), `kern 0x…` (kernel, decompressed
at 0x04000000) and `user 0x…` (MMI code, demand-paged at 0x08000000). The
module docstrings and code comments cite the firmware code behind each
register; this page is the overview. Register layouts marked *inferred*
were deduced from how the firmware uses them, not from documentation.

## CPU and memory

ARM926EJ-S (ARMv5TE) running ThreadX-based MOCOR. Unicorn emulates the
core; `arm_exc.py` delivers exceptions itself, because Unicorn neither
vectors to the guest's handlers nor sets DFAR/DFSR on this core.

| Address | Size | What |
|---|---|---|
| `0x00000000` | 0x16000 | boot ROM until the remap, then a flash alias |
| `0x04000000` | 4 MB | PSRAM: kernel, heap, framebuffers |
| `0x08000000` | | MMI code and resources, demand-paged from flash |
| `0x10000000` | 4 MB | memory-mapped SPI NOR flash |
| `0x40000000` | 64 KB | internal SRAM |

`0x205000e0`: bit 0 = boot ROM at address 0 (cleared by the boot ROM's
last act), bit 1 must be set for a normal boot (else download mode), bit 2 =
the boot ROM jumps to the address in `0x20500164` at once (docs/BOOT.md).

Firmware segments, as `mkelf.py` loads them (`tools/segments.py`). The table at flash
`0x2d748` (source, destination, size, handler) loads kern_data, kern_data2,
iram0 and iram2, and clears `0x04309190`-`0x0439cc94`. Handler `0x109ec`
copies, `0x10990` decompresses and `0x10a14` clears. Observed means in the
scenarios of `tests/regress.py`.

| Segment | Address | Flags | Evidence |
|---|---|---|---|
| ps | `0x00000000` | r-x | executed; mapped read-only (observed) |
| kern | `0x04000000` | r-x | executed, never written once decompressed (observed) |
| kern_data | `0x040c0800` | r-x | code and constants: copied, then executed and never written (observed) |
| kern_data2 | `0x042f8b08` | rw- | decompressed, then written and never executed (observed) |
| iram0 | `0x40000000` | r-x | copied, then executed and never written (observed) |
| iram2 | `0x40002000` | r-x | copied, then neither written nor executed (observed); a restart image: the boot ROM looks for it (`bootrom:0x00001be0`) and calls the code at `0x4000201c`, which writes `0x205000e0`, the remap register, and jumps to 0 (observed: `tools/boot.py sram`) |
| user | `0x08000000` | r-x | executed; pages mapped read-only (observed) |
| rsrc | `0x08500000` | r-- | pages mapped read-only, never executed (observed) |

### Boot stages

Three stages run one after another, and reuse each other's addresses.
[docs/BOOT.md](BOOT.md) goes through what each of them does.
Observed, with every block of the scenarios of `tests/regress.py` looked at:
where each one starts and ends, which code runs, and that every block executed
of the segments below holds the bytes of the image. The flags are from every
write to them in the `tour` scenario: after it is loaded, only rw- is written.

1. The **boot ROM** starts at `bootrom:0x00000000`. The only code it puts in
   internal SRAM is its own: the table at `bootrom:0x00002bd4` has 0x20 bytes
   of `bootrom:0x00002c10` copied to `bootrom:0x40000004`, and the one at
   `bootrom:0x00002bf8` has memory cleared. Its last block is
   `bootrom:0x40000014`, 10 bytes of that copy: it writes the remap register and
   calls address 0, now the flash.
2. The **first boot stage** is flash code: the start of ps, from address 0. The
   table at flash `0x00004ccc` (entries as in the one above) copies and
   decompresses the rest to PSRAM and internal SRAM. It ends at
   `boot1:0x40008c84`, which jumps to flash `0x00010400`.
3. The **firmware**, from there. Its table, at flash `0x2d748`, puts iram0 and
   iram2 over the first stage's internal SRAM.

So three programs stand beside the main one (`tools/segments.py`), with their
name in front of their addresses in the ledger:

| Program | Segment | Address | Size | Flags | Executed bytes |
|---|---|---|---|---|---|
| `bootrom` | rom | `bootrom:0x00000000` | 0x16000 | r-x | 1,818 |
| | iram | `bootrom:0x40000004` | 0x20 | r-x | 10 |
| `boot1` | psram | `boot1:0x04230450` | 0x1414 | r-x | 140 |
| | psram_data | `boot1:0x04231864` | 0x38 | rw- | |
| | iram0 | `boot1:0x40000000` | 0xd68 | r-x | 304 |
| | iram0_data | `boot1:0x40000d68` | 0x14 | rw- | |
| | iram3 | `boot1:0x40003000` | 0x6000 | r-x | 5,000 |
| | iram9 | `boot1:0x40009000` | 0x3f4 | rw- | |
| `iram` | iram0 | `iram:0x40000000` | 0x2f0 | r-x | 320 |
| | iram2 | `iram:0x40002000` | 0x2c | r-x | |

All of it is in the dump: the boot ROM in `bootrom.bin`, the rest in the flash.
What a computer loads over USB in download mode is not, and neither is the
DSP's mask ROM, so neither is in a program. The flash that the first stage
runs (4,644 bytes) is the main program's, at the same address; `boot1` and
`iram` hold it, or ps, only to see who calls them. The `iram` program holds
the bytes of the main program's iram0 and iram2 again: the main program is
analysed without the blocks that run in internal SRAM, and that would change
its numbers.

Demand paging: 0x08000000 is mapped lazily. Each 4 KB chunk of the MMI
image is a separate stream in Spreadtrum's LZMA variant, and the abort
handler has the hardware LZMA engine decode the 1 KB slice holding the
faulting address (the engine's windowed mode). Pages of rsrc, at 0x08500000,
are 4 KB. docs/BOOT.md, "Paging", has the tables, the frames and the way a
fault takes.

### Where functions start

What the analysis can't see by itself, and where `tools/tracks.py` gets it.

- **Calls that ran** (observed). A block is called when lr is the end of the
  block before it in the same CPU mode: `tools/coverage.py`. A lone jump passes
  that on, as a veneer, when it goes where a register says, changes to or from
  Thumb or goes further than a Thumb branch can. What resumes after a page fault
  or an interrupt is no call. A block that the extra runs of `tools/coverage.py`
  (`EXTRA`) called starts a function of the main program too, though what they
  execute is neither counted as executed nor a seed of the analysis.
- **Veneers**: an ARM `ldr pc, [pc, #-4]` (0xe51ff004) and the address it goes to.
  Those that ran are functions, however they were reached, and so are the 2,690
  of ps, kern and user, which are all in the ledger (`symbols/veneer.csv`): 1,746 go
  to ps, kern and kern_data, 910 to user, 31 from the first stage's flash to its own
  memory and 3 to the firmware's internal SRAM. Another 26 lie in what the first
  stage copies to run elsewhere, and are `boot1`'s. 5 more of user, from `0x0829784c`,
  jump into the flash at its second address, where no function starts; only the code
  that turns pictures by any angle (`0x082813c4`) goes there.
- **Switches** (observed at every table that ran; inferred for the others, whose
  code is the same). A Thumb `blx` to `0x040c3310`, mostly through the veneers
  `0x00027d10` and `0x0810efc0`, has a table behind it: a byte n, n offsets for
  the cases and one for everything else, in halfwords from the start of the table.
  r3 selects the case; the code is Thumb and the helper doesn't come back. There
  are 798, and all their offsets lead into their own segment, past the table.
  Inline Thumb halfword switches (`cmp rX, #N; blo` into `lsls rX, rX, #1;
  add rX, pc; ldrh rX, [rX, #4]; lsls rX, rX, #1; add pc, rX` followed by N
  halfword offsets) are recovered the same way (`inline_switches()`). In ARM
  code, `0x040843e0` dispatches into an unrolled FIR loop with `add pc, pc, r1`
  at `0x040844a8` through 16 signed word offsets at `0x040849fc` (`ARM_SWITCHES`,
  inferred).
- **Functions that return.** `0x0400c038`, called through the veneer `0x0810ef08`,
  came back from all 98 of its calls that ran (observed). Ghidra's analyzer for
  functions that don't return takes it for one, and clears the code after its
  calls. Besides the switch helper it finds nothing else, so it is off.
- **Functions that don't return** are those of `symbols/noreturn.csv`, each
  with its evidence (inferred from its code, and observed: no run returns from
  it). The build marks them before anything is disassembled, so that what
  follows a call to one is code only if something else leads there.
  `tools/returns.py` runs every scenario and extra run and checks that none
  reaches the return address a marked function was entered with, at the sp it
  was entered with. The blocks that ran can't tell: a jump reaches
  the code after one of the calls to `0x0400425e`, and that code ran before
  the call did.
- **Far jumps** (observed in the code, one of them in a run). Within a large
  function the compiler uses a Thumb `bl` as a jump that a branch can't reach:
  `0x04042702` does, back to the start of the loop at `0x040416fa`, and the code
  behind it is another function; `0x0827b582` and `0x0827b586` are shared
  return tails reached the same way (inferred). Such a target is in the middle:
  branches or the code before it lead there too, and it uses the stack frame of
  the function. The ledger has these as labels, and both the build and
  `tools/gaps.py` take a Thumb `bl` to a label for a jump.
- **Jumps** to a function at the end of another. One that ran and starts with a
  push of lr is a function when an unconditional branch that ran leads to it. What
  was reached only through a register, or starts with something else, is in the ledger.
- `0x04081144` is a call made with a jump: lr is loaded first, with `0x0408114c`.
- **Code Ghidra decodes in the wrong mode** (inferred, from the code): in
  `bootrom:0x0000278c`, `bootrom:0x000027a8` calls Thumb `bootrom:0x00001e32`
  with `bx ip` after a conditional `moveq lr, pc`, and Ghidra carries the
  callee's Thumb mode onto the ARM return stub at `bootrom:0x000027ac` even when
  ARM context is set there before analysis. The build disassembles
  `bootrom:0x000027ac` as ARM before analysis (`CODE_MODE` in `tools/tracks.py`),
  so its `bx ip` reaches the Thumb call to `bootrom:0x00002824` at
  `bootrom:0x000027b4`.
- **Past the checks before a push** (inferred, from the code): a function
  that tests its arguments and returns before it pushes goes on at a
  conditional branch, where Ghidra's search for function starts sees a
  function. `0x0402578e`, which ARM code calls with a `blx`, goes on at
  `0x0402579a`, and `0x081ef52a`, which the word at `0x081ef878` points to, at
  `0x081ef532`; no call or word leads to either place. The build takes those
  functions away (`INSIDE` in `tools/tracks.py`).
- **A number taken for the target of a call** (inferred, from the code):
  `0x081620d8` compares two halfwords with 0x1428, the mark of a valid state of
  the prediction engine, and calls the function at 0x88 of that state only if both
  are equal. Ghidra also follows the way on which the register of the call still
  holds the mark, and made a function there, in the middle of `0x000013b4`, which
  runs on into it. The build takes that one away as well.
- **Data taken for code** (observed): the image header at `0x00000020`, which
  calls with a null base would lead to (it holds MAGH and TAIL), 0x96 bytes at
  `0x00010836`, most of them 0xff, and the literals at `0x04015f0c` and
  `0x0819234c`, which begin like a push. As code they made functions, which
  called more. The 4-byte literal at `0x080d2970` is also marked so Ghidra does
  not extend it into an 8-byte string over the Thumb code behind it (inferred).
- **The end of the table of T_P_RRA** (inferred). The table at `0x0811d8a8` has
  a word for each signal, by its low byte. The code that reads it,
  `0x08088c5e`, shows an index of no more than 0x4a. The 14 words from
  `0x0811d9d4` on belong to it too: they go on counting where the one before
  ends, from 0x1e39 to 0x1e46, and the next thing in use starts right behind
  them. Ghidra found them only while it took such numbers for addresses in
  the first stage.

- **Runtime interworking** (inferred). The displacement in
  `0x00025158` added to the PC at `0x00025138` selects Thumb
  `0x0001adfc`. The return address set at `0x00025140`
  selects Thumb `0x00025154`. The alternative link at
  `0x00025144` selects ARM `0x0002514c`. That path forms the
  same odd return address and exchanges mode at `0x00025150`.
  The call goes to `0x00024a60`, which enters the exit path
  at `0x0002515c`. The displacement belongs to the initial
  load, so there is no Thumb continuation there. Record the
  indirect branch to the Thumb call explicitly.
- **Stack limit** (inferred). The Thumb entry at `0x000273d2`
  clears the stack limit and passes its incoming link as the
  argument to `0x00022ec0` at `0x000273d8`. That routine calls
  the assertion at `0x00022eca`. The original link has been
  overwritten and `0x000273dc` starts an independent ARM
  routine. Suppress fallthrough at `0x00025154` and `0x000273d8`.
  This gives no general non-return property to the assertion.

### Code in the gaps

After the analysis, `tools/gaps.py` looks in what it left undefined (and in
code that no function owns, which Ghidra disassembled from data pointers
without creating a function) of ps, kern, kern_data and user for functions that
something shows to be code, and `tools/tracks.py` gives the main program those
it finds, round after round until it finds no more (inferred, each of them;
none of them ran). A function needs one of these reasons:

- **veneer**: an ARM `ldr pc, [pc, #-4]` nobody called (where it goes is then a call of it);
- **table**: a word points to it, and a word at the same distance (4 to 32
  bytes) before or after that one points to a function already known, in its
  mode, as in a table of handlers. A word that points to four printable characters and a zero,
  or to data, points to a string or to data, and one below 0x10000 is as likely
  a number: neither is evidence;
- **call**: a function found calls it;
- **pointer**: it begins with a push of lr, and a word points to it;
- **prologue**: it begins with a push of lr, calls a function known, and the
  bytes right before it are no instruction that goes on into it: a function
  can set flags or registers before its push, and then where it starts is open;
- **whole**: it starts right after the last instruction of a function known
  that ends there (a branch always taken, `bx`, a pop or `ldm` of pc, or `mov
  pc, lr`; not a jump that pc computes, whose cases can follow), or fewer than
  4 zeros after it, where no function's flow goes on; it calls functions
  known and found only, at least one; and all it spans, from its start to its
  last instruction, is its own instructions, what they load, or fewer than 4
  zeros up to a word; it reaches nothing before its start. Right after data
  is no such place: the analysis makes data inside code it hasn't found.
  Being whole counts only once every other reason is in, and a function
  whole and no more gives way to one with other evidence where they meet;
- **leaf**: once no stronger reason turns up, a non-zero gap lying between
  owned code (or its literal pool) and an owned function (or its literal pool)
  that partitions cleanly from start to end into one or more sound,
  self-contained flows in the surrounding mode (with every call going to a
  known function, every literal either inside the partition or already
  defined data, and no single-instruction function unless it is an
  unconditional return or branch).

Two entries have separate flow evidence (inferred). The Thumb pointer
at `0x0002c400` selects `0x0001cacc`. Two stores to corresponding
registers each precede a loop counting up to 1000. Both back edges
stay inside the routine and the second loop falls through to the
existing common-exit branch at `0x0001caf0`. The ARM leaf at
`0x081116a0` separates a sign and exponent and shifts a significand.
The test at `0x081116b8` splits off large shifts. The ordinary path
tests discarded bits and handles rounding ties. Both paths return
through the link register, the last at `0x08111728`. No caller is
assumed for this leaf.

Additional flow evidence (inferred):

- The Thumb pointer at `0x0002bbb4` selects `0x0001cb3e`. This
  repeats the store at `0x0001cb34` with a different register bank
  and branches to the same return at `0x0001c99a`. The pointers at
  `0x0806c258` and `0x0822d7ec` select the empty callbacks at
  `0x0806bf4a` and `0x0822d3fc`. The standalone returns at
  `0x000273ca` and `0x0811172c` each follow an unconditional
  return in the same mode. `0x000273cc` takes a stack limit and
  stack pointer in the first two arguments and returns.
- `0x080e4f38` dispatches through offset 40 or returns an error
  on a null method. Its twin at `0x080e4f54` uses offset 44.
  `0x080e613c` and `0x080e6144` load the same field at 184 and
  tail-call `0x080fc054` and `0x080fc1d8` respectively. The leaf at
  `0x080fc3b0` scales an index by 28 and stores a halfword at 32
  before returning. No caller is inferred from adjacency.
- For a one- or two-branch Thumb island across a literal pool,
  require both nearest instructions within a 1 KiB span and all
  branch destinations to have the same Thumb owner. A return after
  a final call must restore the entry register set, substituting PC
  for LR. The four bytes between `0x04081144` and `0x0408114c`
  form a Thumb veneer that takes the address of the following ARM
  instruction and branches through that same register. These
  islands add instructions without creating function entries.

After no more functions or computed-call targets turn up, `in_function_code()`
also disassembles unreachable code strictly between two owned instructions of
the same function (without altering its CFG body): Thumb unconditional `b`
trampolines targeting owned instructions of the same function, ARM pipeline
delay `mov r0, r0` NOPs right after `add pc, pc, ...`, and unreachable ARM
blocks whose sound flow covers the gap and joins owned code of the function or
returns.

Then everything it reaches from its start has to hold: each instruction decodes
as one of the ARM926EJ-S (ARMv5TE, no Thumb-2), in the mode of the function,
and lies outside the copied images below;
it ends in a return, a jump where a register says, an unconditional call to a
non-returning function (`symbols/noreturn.csv` and veneers to them), or a
function already known,
at the start of an instruction of the same mode (code that the analysis made
but no function has is checked as the function's own, and wrong-mode loose
code under a sound flow is cleared when it did not run); it lands on no
referenced, read or explicit data (unreferenced analysis data that nothing
reads or protects is cleared where a sound flow with evidence covers it, or
where an existing function's flow resumes cleanly through it via
`blocked_flows()`), in
no owned instruction and runs into the start of no function, nor into code that
ran: that is the flow of a function that ran, though a jump to it is fine, and
a fall into a **shared epilogue** that ran stands when that epilogue is owned
code (not a function start), nothing in the listing or runs fell into it, and
it only adjusts `sp` or branches unconditionally through owned code straight to
a return (`shared_epilogue()`); what it loads relative
to pc is no instruction, its own, another's or one of another found with it; a
switch (`switch8_r3` or inline halfword switch) goes
on at the cases of its table, as the switches above have them, and the table is
data; every direct call goes to a function known, a function found, or a
tail-called entry in owned code that pushes lr with no fall-through before it
(`pushed_entry()`, which is then split into its own function); a call through a
register is no evidence either way; and none of its bytes is
one the scenarios of `tests/regress.py` or the extra runs read as data:
`tools/coverage.py --reads` notes every read of the main program's segments,
in the flash, in PSRAM and in the pages of user that the LZMA engine decodes,
and an instruction that reads no byte of code that ran reads data. What copies
or checks code reads code that ran too, and is no evidence. A function that
another one's flow reaches is part of that one. Then what is left has to hold
again, its reason and its calls, without those dropped.

What the first boot stage's table at `0x00004ccc` copies with `0x00000888`,
and the stream that `0x0000082c` decodes from it, is the code and data of
`boot1`, not of the main program, so nothing is looked for there. In the main
program it is data, the input of the copy and the decoder (observed: both run
in every scenario), up to where the stream ends: the build defines it before
the analysis, which then makes no code of it. The functions of the first stage
in the flash that `boot1`'s veneers jump to are in the ledger.

### Data in the gaps

When no more functions turn up, `tools/gaps.py` marks as data what something
in what is left shows to be data (inferred, each range, in the same places and
not in the copied images, nor in code that ran in the scenarios or the extra
runs). A gap that a function's flow
goes into (a jump, or an instruction that does not end it) may hold code and
gets no data at all. Whole objects whose start and end are shown come first:
each must fit inside one code segment, hold at least one undefined byte (or
unexecuted loose code, which is cleared when a proven whole object covers it),
touch no owned code, copied image, executed block or flow gap, and replace only
stub data units wholly inside its range (when an existing data unit straddles a
proven object's boundary, only the strictly undefined sub-pieces inside the
object are defined, leaving the straddling unit untouched). For overlapping
tables, copies and parsed formats, keep earlier definitions and add only
uncovered pieces inside the second object's bounds. An overlapping
descriptor alone cannot extend an earlier definition because a registered
count can include reserved indices. For example the loop at `0x081bc6bc`
sums only 24 halfwords despite a registered index limit of 2040. The larger
range would cross a separately indexed digit table and window streams.
Then the per-gap
kinds fill what remains. Bytes one kind takes no other takes:

- **table**: an object whose indexing code bounds its length (inferred, from
  the code of functions in the project): an unsigned compare (`blo`, `bls`,
  `bhs`, `bhi`, or single-value `bne` exclusion inside `[0, n-1]`) dominating
  an indexed load or returned table pointer, including
  right-shifted indices, conditional ARM loads, and compares separated from
  their branch by up to four non-flag-updating instructions; a self-indexed
  asserted table whose entry id field is checked equal to the index before
  skipping an assert call; a counting loop stepping by 1 from 0 to a constant
  bound (with optional 8/16-bit zero-extension, even across unrelated
  instructions), including constant-base pointer-stepping loops stepped in
  lockstep with an up-counter or a constant-initialized countdown; a binary
  search with initial `lo = 0`, `hi = N - 1` or half-open `hi = N`, and
  `mid = (lo + hi) >> 1` (including non-power-of-two strides); a
  sentinel-terminated step-1 loop with no counter bound whose cycle-cut loop
  exit compares either a loaded field against a canonical sentinel (`0`,
  `0xff`, `0xffff`, `0xffffffff`, `0xfe`, `0xfffe`) or a fixed byte prefix via
  `memcmp`/`strncmp` against a constant or stack-copied ROM sentinel,
  including tables handed from a writer or getter through a RAM global to a
  sentinel scanner; an integer-interval bound propagated from leaf clamping
  functions (preserving callee-saved registers across calls), chained ARM
  `cmp`/`cmpls` guards, `ldrb` + lower-bound + bitmask guards (including inner
  fixed-count glyph or zigzag loops), signed non-negative upper bounds, or
  one-hop callers whose forward signed-interval proof bounds `r0` into a
  callee that shifts `r0` right to index a ROM table; a switch-paired
  `(pointer, count)` table set per switch arm (either in a helper returning
  `(r0, *[param0])` or across an in-function switch merging into a counting
  loop); or the seven tables of a Flex-generated DFA scanner bounded by exact
  state reachability from its start states.
- **descriptor**: an object whose length comes from a descriptor that code
  reads (inferred, from the code of the main program):
  - bounded tables whose entries hold both a pointer and a count loaded and
    passed to a copy or compare function in the same function;
  - interprocedural callee bounds: callees that copy or loop over a pointer
    parameter with a constant or parameter count (including unmodified
    prologue `push {r0..r3}` stack spills and pointer-stepping loops),
    JPEG-style Huffman callees copying a 17-byte bit-count table plus the sum
    of `bits[1..16]` value bytes, range-descriptor callees checking
    `u16 lo <= x <= u16 hi` and indexing `ptr[(x - lo) * scale]`, and callers
    copying a constant length from a callee that returns pointers loaded from
    a table indexed by values read from another bounded table;
  - RAM descriptors filled with constant `(pointer, count)` fields by an init
    function (`str const, [r0, #off]`) and read without overwrite by a step-1
    counting loop in its caller;
  - read-only descriptors in initialized RAM verified never written by code
    (`0x04301374`, read by `0x080544ea`);
  - JPEG Huffman words passed to `0x082817a2`, which reads successive
    words from `r0` until its counter reaches the word count in `r1`;
  - length tables registered by `0x08000b0a` (halfword per item, read by
    `0x08000b32`), and compressed tables passed to `0x080eab4c` (pointer in
    `r0`, byte length in `r1`);
  - `0x240`-byte keymaps pointed to by the bounded tables of `0x08217406` and
    `0x0821742e` or returned by the keymap getters dispatched from `0x0821745e`
    (including `0x082172f8`; copied by `0x082174de` through `0x0400b374`,
    indexed as 12 rows of `0x30` bytes by `0x082174b2`);
  - the second-level halfword table at `0x0812d8a6` indexed through the 8
    first-level `(u16 base, u16 bitmask)` tables of `0x08229df4`;
  - the 56-byte soundbank header at `0x040bc5dc` (loaded by `0x080fa3a0`,
    validated by `0x080fa360`) and the tables its pointers and counts/lengths
    at `+0x08..+0x20` and `+0x28..+0x34` name (read by `0x080fc514`,
    `0x080fb87c` and `0x0810a080`);
  - `0x28`-byte menu item arrays pointed to by 28-byte menu-group descriptors
    registered via `0x08000a0c` (read by `0x08000a22` and `0x040340ac`);
  - count-prefixed 4-byte subtables at `0x082c7ff8` indexed by halfword offsets
    in `0x082c7ee4` (`0x080f8678`).
- **copy**: a constant-length copy from a code segment: a call (direct or
  through a veneer) to a copy or compare function (`symbols/libc.csv` plus the
  `memcpy` wrapper `0x0400b374` calling `0x00024ac0` through `0x04087af4`) with
  one or more constant source addresses and a constant length (directly or
  along an equality-narrowed `cmp`/`beq`/`bne` arm), or an inline `ldm` from a
  constant address.
- **Record directory** (inferred). The search at `0x081cc6a2` scans
  eight-byte entries starting at `0x042fd404` in initialized RAM. A zero
  halfword key ends the directory. On a match the search returns the
  pointer at offset four. The caller at `0x081cc6d0` steps through the
  target in 84-byte records until the first halfword is zero. Require a
  completely empty terminal record and count shared targets once. Only
  targets in the code segments contribute to discovery.
- **Menu groups** (inferred). The lookup at `0x08000a22` uses the upper
  half of the ID to choose a registered base and multiplies the lower
  half by 28. Treat each group as one record of that size. For the
  record itself, require a known module below 64 and four resource IDs
  at offsets 8 through 20 with upper halfword `0x4000` or that value
  combined with the module. For a shared title at offset eight, accept
  another resource module only if every 40-byte item has the registered
  module in its ID and that same resource module in its title at offset
  20. This occurs in the groups registered at `0x080eaa1e`.
  Apply the same item checks to style 11. Module 11 registered at
  `0x0820a152` uses it in row 20 at `0x0811e474`. All eight items
  confirm the module and the shared title namespace.
  Check the style and require a nonempty,
  in-bounds item array using the halfword count at offset 24 and
  40-byte stride at `0x040340ac`. Include a reserved zero record only
  at the registered base and only with a valid following record. Module
  zero, registered at `0x0400f908`, has two such slots. Its next two
  records share an initialized RAM array. Match its pointer and count
  against the getters at `0x081a4b74` and `0x081a4b78` without defining
  the RAM target.
- **Bidirectional text** (inferred). The classifier at `0x080f7060`
  caches the results of a binary search over 675 six-byte ranges.
  The possible classes are 0 through 18, including the default of 10.
  The two byte maps loaded at `0x080e4044` and `0x080e4454` use that
  result directly. After the control classes are handled at
  `0x080e39b4`, the first pass skips class 10 and indexes ten columns.
  The halfword actions at `0x080e41c4` and byte transitions at
  `0x080e4218` share the cell index. Starting with states 1 and 2,
  following all transitions reaches rows 0 through 19. The second pass
  uses five columns, halfword actions at `0x080e42cc` and byte transitions
  at `0x080e4338`. Its initial states 0 and 1 reach rows 0 through 5.
  Require contiguous reachable rows and check the action nibbles and
  single flag bit.
- **Input maps** (inferred). The selector at `0x0825ae6e` uses offsets
  of 200 and 400 bytes to select slots. Its seven non-null results
  form an array at that stride. The caller at `0x082176ce` saves the
  pointer for `0x08217668`, which scans halfword pairs until a key of
  65535 and returns the paired value. Each 50-pair slot must have
  distinct nonzero keys, a zero default value at the terminal key and
  all remaining pairs zero. Only those unused pairs are added here.
- **Indexed records and formatter flags** (inferred).
  - The base loaded at `0x04010702` has twelve pairs. The count
    at `0x04010706` and shift at `0x04010708` bound the first
    column. A match reads the other byte at `0x04010714`.
    `0x04011214` checks the second index against five. Subtract
    twelve from the literal at `0x0401123c`. The loads at
    `0x0401124a` and `0x04011250` select either byte of a pair.
  - `0x04065028` supplies eighteen eight-byte entries. The key
    load at `0x04065034` shifts by three. The word at offset
    four is checked for null at `0x04065048` before calling it.
    The loop compares with eighteen at `0x04065064`.
  - The lookups at `0x08247fc0` and `0x08249920` both stop at
    sixteen, checked at `0x08247fea` and `0x08249938`. Multipliers
    at `0x08247fc6` and `0x08249926` give strides of 24 and 36.
    The former takes the name at offset two at `0x08247fd8`.
    The latter also reads the last word at `0x0824995c`.
  - `0x081096c6` selects two 52-byte records. On a key match
    the getter returns the length from offset 40 at `0x081096de`
    and the pointer from offset 36 at `0x081096ec`. The first
    pointer and length describe eight more bytes.
  - Add the PC at `0x0002331a` to the displacement from
    `0x00023316`. The comparisons at `0x00023322` and
    `0x00023326` admit the 17 characters from space through
    digit zero. `0x0002332c` subtracts the lower bound and
    `0x0002332e` reads one flag byte.
  - `0x08250db6` uses a bit position as a byte index. The
    position comes from `0x0824b11e`, which saves the low
    three bits at `0x0824b198`. The single-bit reader resets
    the same position at eight at `0x0824b0fe`.
  - `0x082623d6` supplies the shift lookup indexed at
    `0x082623de`. The selector at offset 36, stored at
    `0x08262512`, also goes to the switch via `0x0826254e`.
    The switches at `0x082606b4` and `0x082603ae` each have
    seven cases. `0x082603e2` through `0x082603fc` test values
    zero through six. The three remaining zeros align a word.
- **Repeated fields** (inferred).
  - At `0x0808aa64` the source displacements 20 and 32 select
    copies of twelve and twenty bytes. The five words before
    those copies match the initialized fields at offsets 1080,
    1084, 1088, 1092 and 1096 of the allocation. The stores
    starting at `0x0808aa44` set the first three and the last.
    The cleared callback at offset 1092 is replaced on success
    at `0x0808aaec`. The first copy begins at offset 1100.
  - `0x080b1848` and `0x080b17de` load the first two rectangles
    in pairs of words. `0x080b17f2` through `0x080b1802` show
    the four halfword coordinates. Two screen rectangles are
    followed by an inset with both axes ordered and in bounds.
    `0x080b8144` and `0x080b81d0` use offsets four and eight
    in a three-word colour group. All three fit in 24 bits.
  - The styles at `0x08040c80` and `0x0803b2b0` share the
    font and first colour. Use the same three halfword fields
    as in the parallel arrays at `0x0825af62`, including a
    zero third colour in the first style. The final individual
    halfword at `0x082c4ebe` matches the literal loaded at
    `0x08038d98` and stored as a halfword at `0x08038d9c`.
  - `0x080490ce` supplies the second of two banks. Subtract
    48 at `0x080490d4` to reach the first. The preceding
    aligned word equals the last zero-based index of both
    four-row banks. Require four consecutive resource IDs at
    offset four of each twelve-byte row in both banks.
  - `0x081bf9a2` points to a resource ID paired with a word
    read at offset four. The same ID occurs in the copy at
    `0x0811bebc`. The three words at `0x08119b70` have the
    outer IDs of the triple at `0x0800513e` and repeat the
    first ID in the centre. The word at `0x08139b24` equals
    the resource literal at `0x0801e624`.
  - `0x08210f58`, `0x08211062` and `0x08211328` index words
    from the same base. Nineteen consecutive IDs have the same
    module. The last two are a resource also present at
    `0x08115b5c` and the default used in the first seventeen
    slots. The module changes on the next word.
  - The key at `0x040a6140` repeats the final word key in the
    82-entry lookup at `0x0405d3b2`. `0x0405d3ba` reads a
    word every eight bytes and `0x0405d3d4` bounds the index.
    The two identical word pairs at `0x08120428` match sixteen
    bytes at offset 200 from `0x000221a8` and independently at
    offset 584 from `0x000222c4`.
  - The selected configuration value at `0x0001e7f4` and
    fallback at `0x0001e7fe` both reach the same word store.
    They match the word at displacement minus eight from
    `0x0001ed04` and its companion at minus four. Only the
    former is enumerated by the getter.
  - Four bytes selected at `0x0828b6f4` precede a run of nine
    ARM callbacks, a null word, two more ARM callbacks in
    increasing address order and a second null. Only the
    interior null needs a definition.
- **Terminated fields and alignment** (inferred).
  - The four-byte comparisons at `0x08258cd0` and `0x08274070`
    use inline literals. Their neighbouring two- and three-byte
    comparisons have a trailing NUL in the same pool. Preserve
    the four-byte operands, then one NUL and three zeros to word
    alignment. At `0x082c7de4` all eight word slots contain two
    printable characters, a terminator and one alignment byte.
  - A 2153-byte stream at the pointer loaded at `0x0825dbfe`
    leaves one zero before the halfword table loaded separately
    at `0x0822ce06`. Apply halfword alignment to wide strings
    even when a larger gap has already been split.
  - The zero at the aligned origin of the division seeds is
    the unused position at displacement minus 128. Validate
    all 64 reciprocals from displacement minus 127 onward.
- **Zero runs outside tables** (inferred). These are separate
  data definitions. Their use is unknown.
  - At `0x00010400` the eight ARM vectors, eight target words
    and eight more ARM instructions end with a transfer through
    a register at `0x0001045c`. The next aligned word is a
    complete zero run bounded by nonzero bytes on both sides.
    Check all eight targets and the independent chip table
    pointer at `0x040c486e`.
  - `0x00025336` plus the PC at `0x0002533a` gives the
    eight-byte conversion state loaded at `0x0002533e`.
    Its zero run continues for exactly one halfword. The
    first nonzero byte agrees with the string pointer at
    offset four of the directory loaded at `0x00015648`.
- **Substitution map** (inferred). The lookup at `0x0825ac42`
  loads the eighth slot in the 200-byte sequence established by
  `0x0825ae6e`. This lookup has its own key rules. It scales the
  index by four at `0x0825ac50` and reads the second halfword at
  `0x0825ac60`. The subtraction starting at `0x0825ac66` maps
  the private-use results to indices checked at `0x0825ac6c`.
  Require eight shared input keys with the seven selector maps,
  36 consecutive results starting at U+E100, the same terminal
  pair and 13 unused zero pairs within that stride.
- **Terminal fields and optional callbacks** (inferred).
  - The getter at `0x04016a64` is called at `0x04000baa`.
    The loop at `0x04000bc6` scales by sixteen, tests the key
    against 92 at `0x04000bca` and sets a sixteen-byte copy
    length for an unused destination at `0x04000bda`. Sixteen
    distinct keys precede 92.
    The terminal row repeats the second field of four earlier
    rows and the last two fields of two others.
  - The list returned by `0x040638cc` has a stride of twelve
    at `0x0403794a`. Three rows and the terminal row with key
    47 have the same two zero fields after the key.
  - The check at `0x0400e454` rejects indices at or above 13.
    `0x0400e472` loads the corresponding pointer at four times
    the index. The last five slots are empty. The check at
    `0x040155b0` accepts indices below eleven, otherwise calling
    the assertion handler. `0x040155f4` indexes that separate
    eleven-word table and checks for a null callback.
  - `0x0401337e` passes a vector through two calls to the
    routine that stores it at `0x08255e70`. The same register
    supplies the word at offset 40 at `0x08255f10`. The separate
    lookup at `0x04013500` adds 44 before indexing another array.
  - `0x081b8b9a` bounds three rows. `0x081b8ba8` follows a
    multiply by twelve. The alternative dispatches at
    `0x081b8c24` and `0x081b8cb4` check callbacks at four and
    eight for null. The second row has an empty third slot.
  - `0x0818d15c` supplies a table of 34 eight-byte records.
    `0x0818d19c` tests the index and `0x0818d18e` loads the
    second word on a match. The last thirteen results agree.
- **Repeated fields and constants** (inferred).
  - `0x0801bf5e` reads offset eight. The loads at `0x0801c11c`
    and `0x0801dad6` use offsets twelve through 24 and 32
    through 44 from that same base. The intermediate word at
    28 matches both the word at eight and the one at 44.
  - Four resource pairs starting 32 bytes before the window
    base at `0x082192ea` have consecutive keys 10 through 13
    and the same resource ID. The five-word copy at `0x080aebee`
    contains four members of the consecutive range 84 through 90
    in module 34. The other three IDs form the matching triple
    immediately before it. The three-word loads via `0x081abf9e`
    and `0x081aaed2` select two sets of resource IDs. The preceding
    triple uses the same first ID and the same namespace for
    both remaining fields.
  - The literals at `0x08040c80` and `0x0803b2b0` select a
    word and colour fields through the halfword reads at six
    and eight respectively. Each repeats the same six bytes
    as the last font word and first colour from `0x0825af62`.
  - `0x0828fd7e` subtracts 24 for another of the eight-byte
    results returned at `0x0828fddc`. Seven of the eight positions
    agree with the two alternatives at minus sixteen and minus eight.
  - `0x04083390` selects a signed halfword for multiplication.
    `0x04082238` selects a full word in the parallel routine.
    Both widths occur twice, and rounding the full word to
    the nearest high half reproduces the short factor.
  - The pool word at `0x04085830` is the negation of the
    literal at `0x040857f8`, and its half is loaded at
    `0x040857b0`. The pointer at `0x04081080` is within the
    same 32-byte range as the four surrounding literal loads.
    The loads at `0x00026d9c` and `0x00026da4` select another
    copy. The pair of word pointers at `0x00026ca0` resolves
    to consecutive words holding the ADI read command and
    data register addresses, in that order.
  - The word at `0x00025194` is a self-relative displacement.
    Adding the slot address gives the ARM entry called by
    `0x0002667c` in the same initialization path. Check both
    the direct call destination and its instruction mode.
- **Wide strings and alignment** (inferred). `0x081af40e`
  and `0x081db0a8` form pointers to two-character line
  separators. Both call the same appender, which reads a
  halfword at `0x0400ecc0` and writes it at `0x0400ecc6`
  through the zero terminator. `0x0803f016` supplies three
  printable UTF-16 units and a terminator, with a length of
  three. Allow a single zero to align a wide string or to
  separate matching odd-sized maps such as the two 19-byte
  class maps. The user segment ends with four ten-byte
  terminated wide names and two zeros to word alignment.
- **Dispatch ranges** (inferred). The loop at `0x040207f2` gets its
  count of 87 from `0x081a4b70` via a veneer. It tests two halfword
  bounds and follows the pointer at offset four in each eight-byte row.
- **Power configuration** (inferred). The getter at `0x000222c4` returns
  the object stored by `0x0001f928`. The loops at `0x00020080` and
  `0x000200d0` index 24-byte records at offsets 0 and 144, stopping at
  IDs 6 and 18 respectively. At `0x00020130` the same pointer supplies a
  callback at offset 864, called at `0x0002015a`. This leaves exactly
  12 more records after the first 6 and 18. The third group has the
  same field layout and an end ID of 12. Require each end ID, zero
  unused slots and the Thumb callback into `0x40000000`.
- **Clock configuration** (inferred). Of the four pointers returned in
  the descriptor at `0x00022c40`, the last supplies the inclusive level
  bounds read at `0x000217a6` and flags at offsets eight and nine read
  from `0x0002188c` through `0x000218a8`. The first supplies frequency
  triples. At `0x00021898` the word offset is 12 times the level minus
  eight, the middle word of a one-based row. The third supplies
  eight-byte key and level pairs at `0x0002181c`. Require levels in
  range and a final key of 65535 with zero payload. The second pointer
  selects five words with an empty slot for level one. For
  levels two through five, the word shifted right by eight is
  the CPU frequency divisor minus one. Dividing the highest
  frequency by this divisor and truncating to whole MHz gives
  each corresponding first word in the frequency triples.
- **Terminated lists** (inferred). At `0x080f8770` a combining-mark
  lookup scales the index by nine then by two. A zero first halfword
  ends the search. Require the entire terminal record to be empty.
  The menu selector at `0x0821275a` supplies several list bases. Resolve
  each return value and follow the loop at `0x08210810` in steps of
  four until the second halfword is 65535. Require both halfwords of
  that record to be 65535.
- **Reciprocal seeds** (inferred). At `0x000274f0` the division
  routine adds 548 to the ARM program counter. The byte lookup at
  `0x00027500` indexes this base by the high byte of the divisor.
  The calls at `0x0002797c` and `0x000279b0` require its high bit
  to be set. For each index i from 128 through 255, the entry equals
  16384 divided by i rounded up. Require the entire 128-byte sequence.
- **Paired text markers** (inferred). The identical three-instruction
  ARM functions at `0x0408135c` and `0x04081408` each return before
  an eight-character header. Both headers match. A distinct letter
  follows each header, then a repeated punctuation character and a
  closing delimiter. Require the same fill and delimiter in both.
  The first non-fill character closes each marker, giving lengths of
  160 and 20 bytes including that character.
- **Tables loaded through literals** (inferred). Resolve each base from
  the named instruction in an owned function. The consumers give these
  bounds independently of any neighboring data.
  - At `0x00011898` the low four bits select one of 16 messages at a
    stride of 50 bytes. At `0x000219f4` the index is checked against
    six and scaled by 16. The second lookup at `0x00021d20` also reads
    the last word. The EIC getter at `0x00022624` supplies five entries
    of `0x0002d108`, stepped by 16 at `0x00020a4a`.
  - The lookup at `0x04000108` indexes words by the input ID.
    The caller at `0x040341be` supplies 54. The 55 slots through
    that index contain distinct resource IDs with upper halfword
    `0x4000`, including the reserved slot for input zero.
  - The search at `0x081a3028` passes 305 keys to `0x081fef06`.
    All keys are distinct. On success the zero-based index selects
    a word at `0x081a303a`. Of those 305 slots, 258 point to code
    and 47 are null, which the caller checks before calling.
  - The caller at `0x0400523a` rejects unsigned indices of nine or more.
    At `0x04005204` the lookup scales the index by eight, checks the
    first word against the index and returns the second. All nine
    records have the expected ID. Three byte lookups use the remainder
    returned by `0x040c3328`. The divisor is 51 for `0x04046778` and
    `0x0404764a`, and 26 for `0x0404a042`.
  - Two drawing paths clamp the side length to 1 through 7 and select a
    49-byte slot at `0x04019e72` and `0x04019fba`. Each contains a square
    of that side length in bytes, with the rest of its slot zero.
  - The alpha blend at `0x0407fd9c` loads a halfword using the combined
    alpha. For source and destination high bytes s and d the index is
    255 minus the integer quotient of ((255 - s) × (255 - d) + 128)
    by 256. Two values of 254 yield index 255. The interior entries
    1 through 254 equal 65535 divided by the index, rounded down.
  - Date editing at `0x081decde` selects one of six rows at 40-byte
    intervals and indexes a word by character position. The formatter
    sets the length to ten at `0x081de5dc`. The month lengths used at
    `0x081de332` match consecutive common and leap years. The dotted
    decimal editor at `0x081df42c` reads two words per position. The
    formatter sets a length of 15 at `0x081df3a8`, with separators
    at positions 3, 7 and 11 matching empty pairs in the table.
  - At `0x08034982` the outer loop indexes 164 three-byte prefixes.
    The inner loop compares up to six packed digits, with a nibble of
    15 marking the end. All nibbles are decimal digits or that marker.
  - Three alphabet searches load extension halfwords at `0x0818af82`,
    `0x0818afaa` and `0x0818afca`. Each tests the same index as the
    primary alphabet, from 0 through 127. The extension lookup precedes
    the last-index check.
  - The filename lookup at `0x081aea2c` checks 35 records of 16 bytes,
    reading a name, a word at offset eight and a flag at offset twelve.
    The conversion at `0x0822a060` maps bytes 160 through 255 to halfwords
    using twice the byte minus 320.
  - The scan at `0x08246e1c` indexes successive words from zero while
    positive. The 167 positive words match all odd primes below 1000 in
    order. The load at `0x08246e50` precedes the signed comparison.
    Include the first nonpositive word that stops the scan.
  - The searches at `0x04078ca2` and `0x04078cca` walk 20-byte records
    from index zero. They test the ID against eight and read the other
    four words at offsets 4, 8, 12 and 16 on a match. The first eight
    records have IDs 0 through 7 in order. No stored sentinel is assumed.
  - The word lookup at `0x08088cd4` uses the low byte of the code.
    The range test at `0x08088d6c` accepts ten codes from 0x1241 through
    0x124a. Even the last can reach the indexed load, establishing a
    prefix of 75 words. The lookup at `0x080bf1a8` checks the index
    against 22, multiplies by six, reads the flag at offset five and
    copies the first five bytes. The caller at `0x080c299c` selects row 21.
  - At `0x0810b964` the JPEG reader isolates the low nibble. For nonzero
    width n it looks up word n at `0x0810b992` and, below that threshold,
    adds word n from a bank 64 bytes further on. For n from 1 to 15 the
    words equal 2^(n-1) and 1 - 2^n respectively. The second reader at
    `0x0810e87a` uses the same displacement and both banks match in full.
  - Character conversion at `0x0815f5e0` clears seven low bits to select
    a page. The byte index is the input minus the start of the range.
    Two consecutive pages share a base for each of U+0000 (`0x0815f6b0`),
    U+0400 (`0x0815f740`) and U+0600 (`0x0815f65c`), giving 256 bytes
    each. Single pages of 128 bytes start at U+0100 (`0x0815f6cc`),
    U+0180 (`0x0815f6ec`), U+0300 (`0x0815f70c`), U+0380 (`0x0815f720`),
    U+0580 (`0x0815f640`), U+0900 (`0x0815f628`), U+0B80 (`0x0815f670`),
    U+0E00 (`0x0815f684`) and U+1100 (`0x0815f69c`).
  - The profile lookup at `0x081f0904` checks the index against 12 and
    scales it by 44. All twelve first words pass the test for one.
    The reader also loads the words at offsets 36 and 40.
  - The three-word copy at `0x0820669e` defaults to row zero outside
    selectors 1 through 20. Normally it subtracts one from the selector
    to form the row. For 13 through 17, `0x082066ba` instead adds 252
    bytes and subtracts 13 strides, selecting rows 21 through 25.
    The original five slots still have the same halfword pair,
    count and width layout as the ordinary rows. Rows 18 through
    20 are all empty. The displacement of 252 is exactly 21
    strides, including that third empty slot.
  - The ADPCM encoder at `0x0826603a` reads a step word with the same
    index it subsequently updates and clamps to 0 through 88. The decoder
    at `0x0825823e` checks the initial index against 89, uses the same
    clamp and has an identical copy of all 89 words. At `0x0825828a`
    the low three bits select one of eight halfword index deltas.
    A separate halfword lookup at `0x08291324` masks the shifted input
    with 14, giving eight even byte offsets from 0 through 14.
  - The MPEG header parser rejects bitrate code 15, layer index 3 and
    sample rate code 3. At `0x08273e3c` it selects one of two version
    groups, three layers and 15 bitrate words. At `0x08273e62` the raw
    two-bit version indexes four rows of three sample rates including
    the reserved row. The mode check at `0x08273edc` uses two bytes per
    bitrate code. Samples per frame and the frame multiplier use two
    groups of three words (`0x08273e7c`, `0x08273ef2`). The slot size
    at `0x08273f06` uses the layer alone. The side information length
    at `0x08273f10` uses the group and a mono flag.
  - At `0x08005cce` the primary alphabet takes a byte below 128.
    Both the ordinary input and the fallback after an escape pass
    this check before the primary lookup. The source at `0x0806c062`
    is passed with count 44. The repeat loop at `0x0806bfd0` doubles
    that count to advance the destination and passes the original
    count to the halfword copy at `0x0806bf12`.
  - The clamp at `0x080fdedc` limits the input to 0 through 1023.
    The lookup at `0x080fdef0` divides by 16 and multiplies two
    halfwords. The quotient indexes 64 entries at the base and the
    remainder indexes 16 entries at byte offset 128.
  - The search at `0x08100384` compares two halfwords and returns the
    third on a match. At `0x081003c8` it advances six bytes and stops
    on a zero first key. There are 36 triples before that key. Only
    the two bytes of the key itself are included at the end.
  - The unsigned check at `0x081099d8` rejects indices of 61 or more
    before `0x08109a00` loads a word to compare with the tag in a
    six-byte entry. The fallback at `0x08109a50` uses the same
    index. The two literal bases are 61 words apart. Require the
    first bank to consist of printable four-character tags and each
    slot in the second bank to be a tag or an empty word. The count,
    loads and contents together establish the full span even where a
    separate indexed table overlaps its suffix.
    A separate lookup at `0x08255454` reads signed
    halfwords only for indices below 61. The result-word lookup at
    `0x082555c8` checks the index against 21.
  - The 64-point transform at `0x0825fad6` starts with width one
    and doubles it over six stages. At width m the loads at
    `0x0825fb30` and `0x0825fb3a` start at halfword m - 1 in their
    banks. The first bank starts 64 bytes after the first literal
    base. The second starts 126 bytes before the second base, or
    190 bytes after the first. The loop at `0x0825fb66` reads m
    signed halfwords from each, giving 63 per bank. All pairs match
    the rounded cosine and negative sine of πi/m scaled by 16384
    for i from zero through m - 1. The magnitude search at `0x0825fcb0`
    starts 112 bytes after its literal base and tests word indices
    0 through 128 inclusive. The thresholds increase strictly to
    the largest unsigned word.
- **Configuration getters** (inferred). The getters store an element
  count through their argument before returning a pointer.
  - `0x0001ecfc` returns eight records. `0x0001e7de` scales the
    index by twelve and `0x0001e7f4` reads the third word. The
    related getter at `0x0001ed04` returns one word eight bytes
    before this base. `0x0001ebcc` indexes it in steps of four.
  - `0x00020d1c` returns one record with a twelve-byte stride at
    `0x0001c0e4` and a final word at `0x0001c0fc`. `0x00020d2e`
    returns one record at displacement twelve. The call at `0x04003190`
    passes its result on to the loop at `0x040047b8`, which scales
    each index by sixteen. `0x00020d24` returns one record at
    displacement 28. Its consumer advances by sixteen at `0x00014e4e`
    and tests the remaining count.
  - A separate getter at `0x00020830` returns a buffer installed
    in slot zero by the call at `0x0402704e`. The zero selector at
    `0x04027034` reaches the slot lookup at `0x04027082`. The caller
    uses a copy size of 48 at `0x04027072`.
- **Month lengths and offsets** (inferred). `0x040049ca` selects
  a row at displacement twelve with a leap-year stride of 26 bytes.
  The halfword lookup at `0x040049d6` uses one-based months. Both
  rows have a zero slot followed by all twelve Gregorian month
  lengths. `0x0400518e` uses displacement 64 and a leap-year stride
  of 24 bytes. The load at `0x040051b2` uses twice the month minus
  two. Both twelve-entry rows exactly match the days elapsed before
  each month for the corresponding year type.
- **Dispatch and method vectors** (inferred). The search at
  `0x04037ec8` uses the count 20 from `0x04037ebc` and a stride of
  16. For each key the last word, read at `0x04037ef0`, becomes
  the first word of the allocated object. For example, `0x04037f24`
  selects method one through this pointer. All 20 vectors have
  the same first and last methods at slots zero and 34. Twelve
  have 35 function pointers. Eight have nulls in slots 15 through
  20 between the same two groups of methods. Check every required
  pointer against an entry in the correct mode and allow the six
  optional slots only as a group. Stop the methods at slot 34.
  Separately, eight zero runs follow the full vectors with keys
  from 1000 through 1012 and 35 distinct targets. Count whole
  zero words from the last callback to the first nonzero word.
  There are three to seventeen words per run. Require all eight
  runs, no internal references, and no trailing zero word at any
  of the twelve other vectors. Six transitions coincide with
  another independently selected vector. The remaining two match
  the string and table pointers loaded at `0x04029bb4` and
  `0x0800adfa`. Classify the 228 bytes as separate zero fill.
  No dispatch beyond slot 34 is implied.
  The group lookup at `0x080676ac` follows a separate pointer to
  a table and a count of 20. It scales the index by twelve at
  `0x080676b8` and reads the callback at offset four at `0x080676d2`.
  All keys agree with the allocation table in order. Each third
  word is zero.
- **Profile data** (inferred). For each of the twelve profiles
  at `0x081f091a`, the byte count loaded at `0x081f0924` is
  converted to a word count and the next word is saved as a pointer.
  The reader at `0x081f0a4a` skips four bytes before loading pairs
  of halfwords. Every header contains type one and a payload size
  exactly four less than the directory size. Use the two agreeing
  sizes and exclude any read beyond that extent.
- **Sample rate tables** (inferred). The halfwords selected at
  `0x0408e524` are three base rates (8000, 11025 and 12000 Hz)
  multiplied by one, two and four. For each of these nine indices
  the corresponding word at `0x0408e550` is the nearest integer to
  pi times 2^30 divided by the rate. Splitting the index by three
  selects a multiplier by remainder at `0x0408a668` and a shift by
  quotient at `0x0408a670`. The multiplier equals the same expression
  rounded after scaling by two to the selected shift. All nine
  combinations agree. The field at offset 92 also selects a divisor
  at `0x0408cb28` and a divided rate at `0x0408ef48`. The latter
  differs from the rate divided by the divisor by less than one Hz.
  Separately, `0x0408d2d4` subtracts sixteen times the arithmetic
  quotient from the input, selecting one of sixteen interpolation
  halfwords at `0x0408d2fc`.
- **Division seeds** (inferred). The ARM addition at `0x08298b90`
  forms a base 308 bytes beyond the visible PC. The byte load at
  `0x08298b94` subtracts the top seven bits of a normalized 24-bit
  significand. Indices 127 down to 64 give 64 increasing bytes
  starting at `0x08298c4d`. Each is within one percent of 16384
  divided by the index plus one half.
- **Script transitions** (inferred). The script descriptor selected
  at `0x08288fd8` has a class pointer at offset twelve (`0x0828732c`)
  and another pointer at offset sixteen (`0x0828768c`). Its four
  six-byte rows match the canonical decompositions of Sinhala
  U+0DDA, U+0DDC, U+0DDD and U+0DDE padded to three UTF-16 units.
  The corresponding slots in the descriptors selected by `0x08288fa0`,
  `0x08288fb0` and `0x08288f84` are null. For the
  matrix loaded at `0x082873d4`, `0x082873ec` scales the current
  state by fifteen. The signed byte load at `0x082873fc` selects a
  successor or stops on a negative result. Following all columns
  from state zero reaches exactly states zero through eleven. All
  twelve rows contain only those states or minus one. The last row
  has a live transition and a further row fails that format.
- **JPEG coefficient order** (inferred). The lookup at `0x0810a750`
  maps the scan position to a halfword index. Require the full
  eight-by-eight diagonal zigzag permutation in words followed by
  all sixteen guard words pointing to the last coefficient.
  The byte lookup at `0x0407ce28` has the identical permutation
  and sixteen guards stored as bytes.
- **Fixed records and copies** (inferred).
  - The getter at `0x000221a8` returns records indexed in steps of
    24 at `0x0001f2a4`. Twelve precede the first ID 46. The
    sentinel clears the pointer, mask and first flag, retaining
    the same final two words as every other row. This identifies
    the full 24-byte slot independently of the key comparison.
    For the separate getter at
    `0x0402fa7a`, `0x0402d536` reads a size and buffer pointer at
    offsets 32 and 28. The second header at `0x0402f852` shares
    the first twenty bytes and uses the same pointer and length
    offsets. Both headers are 36 bytes. The second specifies
    25,279 bytes, including four after the decoder's last read.
  - `0x0404a44c`, `0x0404a452` and `0x0404a448` return sources at
    offsets minus twelve, minus six and zero from a shared literal.
    Format fourteen at `0x0404add0` selects a byte count of six at
    `0x0402df36`. The loop at `0x0402df64` copies three pairs.
  - The loop at `0x04059934` passes both words of a pair, increments
    the index and tests it against ten at `0x04059948`. The getters
    at `0x080c614e` and `0x080c6236` read halfwords at offsets six
    and zero of ten-byte records with a limit of six at `0x080c6142`.
  - Relative to the same base, `0x08206d66` selects eleven six-byte
    records at displacement 96 (selectors through ten at `0x08206d5c`).
    `0x08206d34` searches ten triples at displacement 162, stopping
    at the limit at `0x08206d54`. Their third bytes are a permutation
    of one through ten. `0x08206d00` selects twelve halfwords at
    displacement 192 by the remainder modulo twelve at `0x08206cf6`.
  - `0x0828fc3c` prepares two return lengths. The cases starting
    at `0x0828fd82` use offsets minus sixteen and minus eight with
    length eight at `0x0828fddc`. The eight cases based at `0x0828fc60`
    use offsets zero through 63 in steps of nine with length nine
    at `0x0828fdae`.
- **Bounded lookups** (inferred).
  - `0x04051390` adds 114 to the base and `0x04051394` selects a
    mask by channel count. For counts zero through 64 the mask has
    as many low bits set as the count's bit length, at least one.
    The next byte fails that rule. The signed byte map at `0x04057e34`
    starts at a remainder modulo 51 and wraps at 51 at `0x04057e48`.
  - `0x08003a14` selects one of three rows and the switch at
    `0x08003a2c` selects one of three columns. `0x08003a5e` uses
    six-byte rows of halfwords at displacement minus 92. `0x08003a6e`,
    `0x08003a78` and `0x08003a58` use twelve-byte rows of words at
    displacements minus 72, minus 36 and zero.
  - `0x0800682e` limits the direct byte translation at `0x0800689c`
    to inputs below 128. `0x080234d2` bounds the delay index below
    ten for the word load at `0x080234e4`. `0x080f1ad4` checks the
    index against sixteen before the word load at `0x080f1b6a`.
    Entry zero is zero and entries one through fifteen equal 65536
    divided by the index, rounded down.
  - The length selection at `0x0815fe78` yields one through four.
    `0x0815fee4` selects a word by length minus one. The complete
    six-word bias table also contains the legacy five- and six-byte
    entries. Each bias is the initial marker shifted six bits per
    continuation plus the similarly shifted continuation markers,
    modulo 2 to the power 32. All seven leading masks including
    slot zero agree at `0x0815fe58`. The comparisons
    at `0x0816036c` and `0x081626bc` each use 32 bytes, bounded by
    the loop test at `0x08160380` and length check at `0x081626b4`.
  - `0x082771e4` limits the lookup at `0x082771e8` to nine words
    even though every result is null. At `0x08276e2c` the low six
    bits select the padding length for the block at `0x08276e3a`.
    For offsets below 56 the length is 56 minus the offset, otherwise
    120 minus the offset. Offset 56 requires all 64 bytes.
- **Complete rows and parallel arrays** (inferred).
  - The getter at `0x00010a50` returns six records. The loop at
    `0x00018408` advances by 24 bytes. The address calculations at
    `0x000144e0` also multiply by three then eight. The literal
    at `0x00020d24` plus 28 and 44 gives two 16-byte RAM
    range records. The second repeats the last two fields of the
    first, starts at its base plus its length, and has a page
    aligned length. The caller at `0x00014e36` reads base and
    length and steps by sixteen. It selects only the first.
    The pairs returned by `0x00020d38` start at displacement 60.
    `0x0001c0b0` steps eight bytes to the first all-ones key
    after 52 ranges. The separate search at `0x00016b5e` reaches
    the first all-ones key after 106 pairs. In both cases the
    entire pair is all ones.
  - `0x00018082` supplies the directory saved at `0x00015462`.
    The loop at `0x00015432` steps by 24, reading the pointer
    at twelve. Row one supplies six-byte threshold records.
    `0x00015496` loads the pointer, `0x000154bc` limits the
    search to ten, and `0x000154f2` reads the percentage at
    five. Require increasing lower and upper thresholds, zero
    at four, and both halfwords 65535 with a final 100 percent.
  - `0x040659e4` selects records with a stride of twenty and
    reads fields at four and twelve. `0x04065a2a` reads the
    pointer at sixteen. The three rows have consecutive indices
    zero through two and the same pointer. `0x04076e7e` uses
    four key and value pairs, reading the word at four on a match.
  - The searches at `0x0804b01a` and `0x0804ae8e` use eleven
    and twenty twelve-byte rows. The first subtracts 132.
    Both read a result at eight. `0x08247bf6` and `0x08247f4c`
    select 24 and nine eight-byte rows separated by 192 bytes.
    Both load a callback at four. `0x0825348a` searches eight
    32-byte rows, each with a key and a terminated name in the
    remaining 28 bytes. The last also has zero fill.
    `0x0825aaf0` searches eighteen byte pairs and returns the
    second byte. The selector at `0x081eafc8` scales by eight.
    The alternatives read a halfword ID at zero or a pointer at
    four, including row zero.
  - The lookup at `0x0404ceec` uses four mode-two banks at
    displacements minus four, zero, four and eight. The second
    is the first plus fifteen modulo 51, and the fourth is
    the third plus fifteen modulo 102.
    `0x0404cf10` selects mode-three banks at displacements
    sixteen, 24, 32 and 40. Each has eight entries, with the
    same fifteen-frame difference modulo 102. `0x0404c774`
    adds sixteen to the third bank to select a fifth one,
    two groups of four advancing by four with a 51-frame
    difference modulo 102. `0x0406bb84` and its displacement
    four use the same counter, initially zero and incremented
    up to four at `0x0406be90`.
  - The dialling character sets at `0x0401d1f0` include two
    four-halfword alternatives at twelve and 28, each repeating
    the three dial keys in order or with a separator. The copy
    at `0x0401d20a` adds 36 for the following alternatives.
    The bit mask lookup at `0x08016eca` stops at seven.
    `0x08018c42` loads both words at four and eight.
    `0x0820f010` subtracts 22 before loading two words at
    sixteen and twenty. `0x0818e3ea` loads three words.
    `0x082350de` uses the low two bits for a halfword lookup,
    and `0x08250988` uses the high two bits of a byte.
  - The padding length used at `0x080d9a90` is 56 less the
    residue for residues below 56 and 120 less it otherwise.
    Residue 56 requires 64 bytes. `0x080e43c8` uses two banks
    of four bidirectional class increments. The index at
    `0x080e43f8` is class minus one plus four times level parity.
    `0x081f3978` and `0x081f3a20` supply two-byte alpha strips
    at consecutive two-byte displacements. The caller sets a
    height of two and `0x081f2e0c` reads an alpha byte per row.
    The five word slots selected at `0x0825af62` have matching
    halfword slots beginning at twenty. `0x0825b038` pairs
    word two with halfword two. Two further groups each contain
    five identical halfwords, one group per parameter.
- **Repeated constants** (inferred). Require equality across
  the entire independent load width at each location below.
  These copies need no assumption about which one is used.
  - The three-word loads at `0x081bcf48`, `0x0800513e`,
    `0x081b1d42`, `0x0801ed34` and `0x08092028` have matching
    copies at `0x08115830` and `0x081182d4` for the first,
    then `0x08115c04`, `0x08118128`, `0x081182bc` and
    `0x0812040c` respectively. The four words loaded at
    `0x08024ad0` repeat at `0x08120550` and `0x08120560`.
    The two words at `0x08051834` repeat at `0x081205b0`,
    `0x0812a9ac` and `0x0812aa04`.
  - The three words read at displacement twelve from the
    literal at `0x0818ee66` repeat at `0x0829a554` and
    `0x0829a560`. The three loaded at `0x080fd1fe` repeat at
    `0x082c93a4`. At `0x082096f6` the selector precedes 32
    repetitions of one printable UTF-16 code unit and a NUL.
    Only 23 halfwords are registered. The terminator bounds
    the complete string independently of that count.
  - The Tamil vowel signs U+0BCA through U+0BCC have canonical
    decompositions of two code units each. Require three rows
    of three units including one zero per row. The directory
    at `0x081538ac` supplies the count and pointer.
- **Strings, literals and branches** (inferred).
  - `0x04304db4` selects four drive letters at a stride of
    32. `0x04304294` selects ten names at a stride of eight.
    `0x043042e4`, `0x042fb3dc` and `0x04096d04` supply six,
    three and four word pointers. Check every printable string
    and its terminator and require its end to match the next
    pointer, allowing duplicate references to an empty string.
  - `0x00011dac` selects a default string passed at
    `0x00011e10`. The alternatives at `0x080e755c` and
    `0x082773bc` supply empty strings to `0x082772a8`,
    which measures a string and reserves one extra byte.
    The ARM addresses formed at `0x0808b08c` and `0x0808b350`
    use the PC eight bytes ahead. Both tags have the same
    four characters and a terminator.
  - Two ARM loads 408 and 332 bytes before `0x0407fa94`
    both resolve to this word using their own PC displacements.
    Require both loads and their full width. `0x0402ad48` supplies a
    repeated word source via `0x0402aafc` to `0x0402aac6`.
    The switch at `0x081c54ec` guards thirteen halfwords.
    Scale each by two, add the PC at the indirect branch
    and require every destination in the same Thumb function.
  - A final Thumb branch after an inline pool can follow up to
    three zeros to word alignment or a referenced three-character
    string and its NUL. Require the same function before and
    after the pool and at the decoded branch destination.
  - `0x0404cb5a` adds eight to the third four-channel bank
    before indexing by the same channel. The lookup at
    `0x0800b992` adds four and uses twelve times the index.
    Each of the 76 records begins with its own index, followed
    by a word and a value at offsets four and eight. The next
    ID is 255. The seven words at `0x08018fbe` use the
    remainder modulo seven returned by `0x08191b50`.
  - `0x0806c37a` branches through the callback at offset
    twelve. The two state pointers preceding it agree with the
    bases used by the first two callbacks at `0x0806c2e2`
    and `0x0806c31e`. They differ by twenty, the size of the
    five words processed by each. The first field is zero
    and all three callbacks are Thumb entries.
  - `0x081062b2` selects a code-length array. The comparison
    at `0x081062e0` runs from one through sixteen. Slot zero
    is empty as in the alternate 17-byte table. `0x08162778`
    selects a three-byte signature with an explicit loop limit.
    `0x0818f69a` reads the first of four word-aligned tokens
    each containing two printable characters and two zeros.
    The next slot fails that format. The literal at `0x0821a1a0`
    plus four holds a terminated two-character UTF-16 format
    specifier. The registration at `0x081d67de` covers the
    first halfword before the following window stream.
  - The alternatives at `0x081ec1b4` and `0x081ec1b8` each
    have three ARM callbacks and a parameter at twelve, read at
    `0x081ec208`. The two pairs of words read via `0x080c42aa`
    and `0x080c43a2` match both pairs at `0x082bb478`.
    The selector at `0x081eafc8` is checked up to index 21.
    All 23 stored IDs increase and each name starts immediately
    after the preceding terminator. The final pair matches the
    same layout even though the checked path excludes it.
  - `0x0817d5c6` uses the same 64-byte maximum and identical
    padding as `0x080d9a90`. `0x080f238a` selects the identity
    triple for a numerator of one. `0x080f234c` returns the
    unadjusted pointer in this case. Its two outside weights
    are zero and the three sum to 255.
- **Search results** (inferred). A search can establish only the
  key of the final row on its comparison path. For these tables
  the matching path and the fixed record layout also establish
  the remaining fields. Retain keys already defined.
  - `0x00010ef0` uses a limit of two and a stride of 20. Each ID
    precedes a 16-byte name slot. `0x00010fb8` selects a second
    pair of the same form. All four have a newline followed by
    zero fill. `0x00012864` scales by 20 at `0x0001286a` for the
    names used at `0x0001288a`. Fourteen consecutive slots each
    contain a nonempty printable name, NUL and zero fill. The
    fifteenth fails this format. `0x000137f6` selects the two
    68-byte layouts also present at `0x00000760`. Both copies
    agree over all 136 bytes.
  - `0x04060568` searches 534 eight-byte records and reads a
    result word at four. `0x0405f818` uses a limit of 495 and a
    sixteen-byte stride. The last word in every row is zero.
    `0x04065eb8` adds 64 and searches nine forty-byte rows.
    The masks are successive powers of two and a match copies
    the 36 bytes after the mask.
  - `0x080028d6` and `0x080028d0` select 894 and 23 twelve-byte
    rows. The two halfword keys precede two result words. The
    name search at `0x08003778` has 162 six-byte rows with text
    at two. `0x08098d7e` has 70 four-byte rows containing a key
    and language code. `0x081a4cd0` and `0x081a4c9a` have 22 and
    five eighteen-byte rows. The halfword key precedes a string
    field at two. The last string in each fits with zero fill.
  - `0x080c938c` and `0x082191fc` have 230 rows each. `0x08217408`
    and `0x08217434` have 779 and 389. Each loop scales by eight
    and loads a word at four when the initial halfword matches.
- **Number formatting and locale** (inferred).
  - Each alternative prefix has its own word-aligned address.
    The groups starting at `0x000236bc` and `0x0002376e` have
    four and two alternatives. `0x000237ec` and `0x0002549a`
    each begin a choice of four signs. Require consecutive
    addresses, an empty first slot and terminated short strings.
  - `0x0002528a` divides the biased exponent by 55. `0x000252b0`
    plus the PC at `0x000252b4` less 186 selects five twelve-byte
    factors for powers of ten with exponents 1, 2, 4, 8 and 16.
    `0x000252d6` plus the PC at `0x000252da` less 164 selects four
    sixteen-byte factors for 55, 110, 220 and 440. Each exponent
    is biased by 16383. All significands match independent integer
    rounding to 64 bits. Each extra word agrees with its rounding
    direction. `0x00025e7a` plus the PC at `0x00025e80` selects
    the eight-byte positive infinity value.
  - The displacements at `0x000285c4` and `0x00028614` added to
    the PC at `0x000285c8` and `0x00028618` lead to locale names.
    Each has a size word four bytes before the name and a back
    displacement of eight before the payload. The sizes are 28
    and 272. The second contains the classification table and
    three bytes of fill inside the declared length.
- **Directories and parameters** (inferred).
  - The four directory loads at `0x080011c6`, `0x080262ca`,
    `0x081b972c` and `0x08067d12` feed `0x08000eac`. The lookup
    at `0x0820671a` reads the count at four, multiplies by 24
    and uses the callback at twelve. Require one record and a
    known function with matching mode. `0x081d7bf6` selects a
    single forty-byte menu item. The selector is checked against
    one and the title field is at twenty.
  - `0x080490aa` addresses two sets of four twelve-byte records
    at displacements minus 48 and zero. The first search uses
    three entries and the second uses one at displacement 36
    within each set. All four corresponding values agree.
    `0x08003d5c` indexes eleven resource words through index ten.
    `0x0801dbe6` subtracts 176 and indexes seven resource words
    by a weekday computed modulo seven. `0x0822348e` uses the
    count of fifteen in initialized RAM at `0x04304a14`.
  - `0x0403a508` and `0x0403b48c` each return a name pointer
    and type word preceding a callback array. `0x0403df3c`
    adds sixteen to reach four mask and callback pairs. The
    masks double from one through eight, followed by an empty
    pair. `0x080e5160` returns a descriptor whose leading word
    is checked by `0x0808aa90`. It contains the allocation factors
    at twelve and twenty and an aligned pointer at 32 to a
    terminated UUID in the 8-4-4-4-12 hexadecimal format.
  - `0x040110f8` has eleven halfwords checked before indexing.
    `0x0402df36` takes byte counts for selectors zero through
    fourteen. `0x04035054` selects between two banks separated
    by 36 bytes. Inputs one through three become indices zero
    through two and each copies three words. `0x04043b22` and
    the two alternatives at offsets five and ten use the same
    limit of five. `0x04047c34` adds 102 and indexes by the
    remainder modulo 51.
  - `0x040321cc` selects three complete eight-byte sequences.
    For bit positions zero through seven these are a full byte
    shifted right, a full byte shifted left by seven less the
    position, and the high bit shifted right. `0x0407ae38` masks
    the index to one bit. `0x0407a660` and `0x0407aa78` each use
    two bits. Each multiplies by two and reads a halfword.
  - `0x04069460` selects fifteen increasing halfwords and
    `0x04067c34` uses a nibble to select sixteen halfwords.
    `0x080c8360` has eight successive halfword powers of two,
    from 2 through 256, after which doubling fails. `0x080fe450`
    selects parallel byte shifts with a separation of eight.
    `0x08108e38` selects complementary masks by a bit and its
    exclusive OR with one. `0x0806bc64` supplies one word to
    the stack. `0x082771fc` and `0x08277210` each select two
    words after comparison against two, including null results.
  - `0x08200290` uses four power class banks at five-byte
    intervals followed at 20 by three band tables at 32-byte
    intervals. Each covers the five-bit power level domain.
    The two higher bands share the same descending two-unit
    steps and zero plateau, with band-specific high indices.
    `0x08200782` indexes three sixteen-byte random access
    banks with the same four-bit selection. The two delay banks
    at 16 and 32 repeat their respective five-value cycles.
  - At `0x08039bc8` the year less 2000 selects a halfword.
    All 129 values match cumulative days for 128 years, with
    every fourth year including 2100 treated as leap. At
    `0x08039be2` two sets of thirteen halfwords separated by
    26 bytes match all month offsets and both year totals.
  - The reverse seven-bit map is 128 bytes after the literal
    at `0x080be5d2`. Rebuild all entries from the primary map
    128 bytes before it. Use space for missing values, skip
    space in the source and retain the last duplicate. For the
    byte map at `0x0800689c` restore the GSM currency sign and
    inverted exclamation and question marks at positions 36, 64
    and 96 before inversion. Require all 256 entries to match.
    `0x0815f6c4` selects the first of five page-specific maps
    returned to `0x0815fb34`, which masks the index to three
    bits. `0x0827407e` indexes 74 pointers and compares four
    bytes. Require every pointer to advance by five and each
    tag to be printable with a final NUL. `0x0828da8c` supplies
    offsets indexed from one through sixteen inclusive, with
    zero at index zero.
- **Literal fragments** (inferred). A PC-relative load from
  owned code proves the width of its literal even when existing
  data covers a suffix. Preserve that data and define only the
  uncovered prefix. Aligned pointers in initialized kernel data
  also identify terminated strings. Where code references a
  complete printable string and copies exactly its characters,
  preserve the copy and define the NUL separately.
- **Configuration directory** (inferred). The getter at `0x0403798a`
  returns the directory after storing a count of six at `0x04037986`.
  The caller at `0x0401667a` loops to that count at `0x04016716`.
  It scales each index by 44 at `0x040166e2`, loads the pointer at
  offset 20 and follows the callback vector at offset 24 of that
  header. Observed reads of the first header include both final
  halfwords at offsets 28 and 30 (`0x0400169c` and `0x040016b0`).
  Each 32-byte header also points at offset 20 to the configuration
  copied at `0x040166aa`. The size at `0x0401668a` is 24 bytes.
  All six vectors have nine Thumb code addresses, two nulls and
  six more Thumb code addresses. The null slots are tested by code,
  including the load at `0x04001708`. The last pointer in each
  17-word vector resolves to a function entry. Each subsequent word
  fails the Thumb pointer layout. Check the three spans separately.
- **Callback maps** (inferred). Four getters return row counts and
  store table pointers derived from one literal. The caller's stride
  and last field give the size of each row.
  - `0x040379a6` returns nine rows at displacement zero. The search
    at `0x04030bd8` indexes three words per ID. The second callback
    is read at offset eight at `0x04030c88`.
  - `0x040379b0` returns six rows at displacement 108. The search
    at `0x0406a764` scales by 16 and `0x0406a788` reads offset 12.
  - `0x040379bc` and `0x040379c8` each return three rows, at
    displacements 204 and 240. Both users index three words per
    row and take the last at `0x0406ad4c` and `0x0406b364`.
- **Low-bit masks** (inferred). The word loads based at `0x04068b2c`
  and `0x0406c6bc` feed bitwise AND. At `0x080f01b6` the mask base
  is eight bytes past the literal. Check every word against `2^i - 1`
  from zero through 16, 12 and 16 respectively, and require the next
  word to break the pattern. A separate load at `0x080eff88` uses
  the eight bytes before the last mask array. Shifts by 30 to the
  left and 29 to the right select an even offset from zero through
  six for the halfword read at `0x080eff8e`.
- **Alpha samples** (inferred). The renderer at `0x081f28c4` reads
  one byte per pixel, shifts it up 24 bits and advances the source by
  one width per row. The width and height fields at offsets 20 and
  22 are five and six for `0x081f3838` and `0x081f38a4`, four and
  four for `0x081f393c` and `0x081f39a0`. The vertical strip at
  `0x081f3868` uses four bytes, one per row at `0x081f2e0c`.
  At `0x081f3358` only the column indexes the source. The strips at
  `0x081f38e0` and `0x081f3914` therefore use three bytes each.
- **Keyed lookups** (inferred). Two searches share a literal base
  and use eight-byte rows. `0x0818f75c` sets a limit of 20 for
  `0x0818f874`, which adds 32, checks a byte at offset four and
  reads the result word at zero. `0x0818f760` sets the other limit
  of 53 for `0x0818f814`, which adds 192 and compares two bytes
  at offset four. The back edges test the limits at `0x0818f8aa`
  and `0x0818f846`. The result lookup covers the first word of
  the last row. The two-byte comparison at `0x0818f824` also
  reads the key at displacement 192 plus 52 strides plus four.
- **Byte maps** (inferred). The escaped character lookup at
  `0x080be5ec` uses the base loaded at `0x080be5d2`. The ordinary
  lookup at `0x080be602` uses that base minus 128. Both reject
  bytes at or above 128 (`0x080be5dc` and `0x080be5e8`).
  `0x0404f0a2` indexes by the second argument. At `0x040503ce`
  and `0x040503ec` it is the remainder from division by 104 at
  `0x040503ae`. `0x08200a10` adds 48 to its literal and indexes by
  the remainder from division by 51 at `0x08200a04`.
- **Sentinel** (inferred). The getter at `0x040638cc` returns a
  pointer to records indexed in steps of 12 at `0x0403794a`. The
  comparison at `0x04037950` finds the stop ID 47 in the fourth
  record. Include three records and only the stop word.
- **Drawing masks** (inferred). The guards at `0x04019912` and
  `0x0401a0d2` reject widths above five. Both loads at `0x04019918`
  and `0x0401a0d8` select a pointer at the literal base plus four
  times (width minus one). For widths one through five, the radius
  at `0x0401992a` is half the width rounded down. Both loops include
  the two endpoints (`0x04019994` and `0x040199a0`), reading one word
  per cell at `0x04019972`. This gives sides 1, 3, 3, 5 and 5.
  The first mask has a separate extent check. Its nine words match
  the two 3 by 3 masks in layout, with four equal corners, four
  equal edges and the same peak at the center in all three. Require
  positive corners below the edges and edges below the peak.
  Without that match only the first word is covered.
- **Coefficient banks** (inferred). The byte extracted at `0x08291354`
  indexes four independent bases loaded at `0x08291360`, `0x0829135c`,
  `0x082913bc` and `0x082913b8`. At `0x08291364` and `0x082913c0` the
  same doubled index selects signed halfwords for two calculations.
  Each bank fits a rounded progression of 31 samples. For index `j`
  the magnitude is `round(A * 10^(-3*p*j/160))` with a separate
  positive amplitude `A` per bank. The powers `p` are 2, 4, 1 and 3
  in address order, with signs minus, plus, plus and minus. Intersect
  the possible amplitudes from each half-unit rounding interval.
  All 31 intervals overlap in each bank and the 32nd rules out every
  remaining amplitude. The four loads agree on a 62-byte stride.
  This bounds the stored sequences without assuming the byte index
  is clamped to 30.
- **Resource IDs** (inferred). The bit scan at `0x08032ad6` emits
  positions at `0x08032af2` and stops at 16 at `0x08032afc`. The
  callers at `0x0802c76e` and `0x0802dbcc` request one position each,
  with a zero default. The first passes that byte at `0x0802c7b4`
  to the indexed word load at `0x080319dc`. The second scales it
  by four and adds 100 to the literal at `0x0802dbf0` before the
  lookup at `0x0802dbf8`. A third table matches the second in all
  16 words. The loop from `0x0802d45c` to `0x0802d4e4` passes indices
  1 through 15 at `0x0802d4cc` to the word lookup at `0x0802d29e`.
- **Drawing operations** (inferred). The count and directory loads
  at `0x081ed118` and `0x081ed11c` select two 16-byte rows by name.
  The count at offset four bounds the loop at `0x081ed564`. The
  pointer at offset eight addresses 12-byte operations, indexed by
  three times the loop index scaled by four at `0x081ed2ac`.
  The halfword at `0x081ed318` distinguishes rectangles from polygons.
  Only type one follows the pointer at offset eight to a point count
  and pointer at `0x081ed360`. The allocation at `0x081ed3a4` is four
  bytes per point. The copy loop at `0x081ed4c4` reads two halfwords
  per point and advances each coordinate by four bytes. The first row
  has four polygons of four points each. The second has one rectangle.
- **Paired word arrays** (inferred). The calls at `0x080aa894` and
  `0x080aa91e` each pass two pointers and one count. The loop at
  `0x080aa7c4` reads that many words through the first pointer. At
  `0x080aa7ae` the same count times four gives the allocation size
  and the copy length for the second pointer at `0x080aa7bc`.
  Each path computes these byte offsets from its literal load.
  Only the two arrays are covered.

  | Load | First offset | Second offset | Words each |
  | --- | ---: | ---: | ---: |
  | `0x080aa854` | -44 | 0 | 3 |
  | `0x080aa862` | -76 | -32 | 8 |
  | `0x080aa876` | -184 | -176 | 2 |
  | `0x080aa886` | 12 | 28 | 4 |
  | `0x080aa8dc` | 84 | 152 | 7 |
  | `0x080aa8ec` | 44 | 112 | 10 |
  | `0x080aa900` | 204 | 248 | 5 |
  | `0x080aa910` | 180 | 224 | 6 |

- **Shift-reduce parser** (inferred). All offsets below are bytes from
  the literal at `0x080be22e`. Start with state zero and try each token
  class from `0x080be262`, including zero and the out-of-range class 26.
  Add the class to the signed action base for the state. At `0x080be26a`
  the index must be below 41 and the check halfword at +176 must match
  the class. The action at +94 shifts a state, with 38 accepting before
  a push. Otherwise `0x080be2b0` reads the default rule at -94 by state.
  A zero default ends that path.
  For a reduction, pop the count at -156 (`0x080be2bc`) and use the
  left side at -218 (`0x080be41e`), both indexed by rule. At
  `0x080be438` add the exposed state to the goto base at +42 indexed
  by left side. Reuse the same checked action arrays with the exposed
  state as key, falling back to the destination at -52 (`0x080be462`).
  Push the destination and retry the token. Replaying these table
  operations reaches states 0 through 37, rules 1 through 30 and
  left sides 18 through 25. Include the accepting state
  in each state array. Its default is zero and its action base
  is the same negative sentinel used for default actions. Both
  rule arrays have a zero at index zero, so the physical counts
  are 39 states, 31 rules and eight goto entries per array.
- **Solar terms** (inferred). The lookup at `0x08206cb8` uses a byte per
  month from January 1900. The calendar clamps months to 1 through 12
  at `0x08206d82` and years to 1900 through 2100 at `0x08206d92`.
  All 2,412 bytes decode to two days per month. Subtract the high nibble
  from 15 for the first day (3 through 9) and add the low nibble to 15
  for the second (18 through 24).
- **Transform coefficients** (inferred). The selection at `0x0408b4c0`
  pairs a window with rotations for N = 64 or 128. The calls starting
  at `0x0408c05c` and their alternate path read 48 + 80 or 96 + 160
  consecutive halfwords via the multiply loop at `0x04086668`. The
  windows mirror around a flat maximum. The rotations at `0x040850c0`
  skip the initial identity pair. All N/2 word pairs match cosine and
  sine of πi/N scaled by 32767, starting at i = 0.
  The stage tables selected at `0x0408a390` and `0x0408a378` feed the
  six-word loads at `0x04082ccc` and `0x04082ff0`. Each stage rereads
  the same groups before advancing to the next stage. The initial byte
  stride is 32 or 64, divided by eight for the group count, then
  quadrupled. This gives N/16 and N/4 groups. For each stage of G groups,
  group i has three pairs for harmonics h = 2, 1, 3. At angle πih/(2G)
  the pairs are cosine minus sine and sine, both rounded in Q30.
- **Cluster boundaries** (inferred). The Myanmar and Khmer loops at
  `0x080ff8dc` and `0x08289f50` first map 96 characters starting at
  U+1000 or U+1780 to word properties. Their low halfwords plus the
  joiner and non-joiner classes cover 19 or 12 columns. Starting in
  state zero, each signed byte selects another row or stops the loop
  if negative. Myanmar row 11 lies inside the resulting array,
  between reachable states 10 and 12. It contains four distinct
  reachable successors and a stop value. Accept an internal skipped
  row only when every column is a known successor or stop value,
  at least two successors occur and the row contains a stop of −1.
- **Image scaling** (inferred). The 79 thresholds at `0x080f24a2` match
  every reduced fraction N/M with 1 ≤ N < M ≤ 16, in increasing order,
  truncated to Q16. All 79 pairs match, including the last threshold
  where the search falls back to unity. The switch at `0x080f236e` picks
  a bank by N. The offset at `0x080f2358` is 3N(M−N−1) bytes. Bound
  each bank through its last matching denominator. Require zero rows
  for skipped ratios and N triples per populated row, each summing to
  255 or 256 for the weighted sum shifted right eight at `0x080f21bc`.
  The six-triple bank has an additional unreduced 6/15 row.
  The 6/14 row is empty and all six triples for 6/15 sum to 256.
  After the first edge triple the phases repeat with period two,
  as for 2/5. This identifies stored coefficients without assuming
  the reduced-ratio search selects them.
- **Command descriptors** (inferred). The store at `0x081eab8c` installs
  `0x081355cc` at context offset 0x1a2c. The lookup at `0x081ea5e2` uses
  16 times the command ID and checks that ID against the first halfword.
  IDs 0 through 75 have nonzero mode masks in the low four bits and valid
  descriptors. The next record is empty and excluded. At `0x081ea25a` the
  descriptor at field +4 supplies the copy length and source. Require that
  many printable characters and a NUL. The validator after `0x081ea5e2`
  checks the argument count at +8 and steps by eight through the array
  at +12. Each argument has a halfword type and count and a word pointer.
  Type 1 steps through pairs of ordered integers, type 2 through string
  descriptors, and type 3 has no children.
- **Thai shaping** (inferred). The lookup at `0x08100590` maps U+0E00
  through U+0E5B to 19 classes. Each state has 19 pairs of bytes. The
  second selects an action and the first returns to the caller as the
  next state. Starting at zero reaches 52 states. Include only visited
  rows. The font tests before `0x081009dc` select modes 0, 1 and 2. Four
  actions index seven halfwords per mode (U+0E31 through U+0E37 or
  U+0E47 through U+0E4D). Another indexes three for U+0E38 through
  U+0E3A and four for the preceding U+0E0D through U+0E10.
- **JPEG quantizers** (inferred). The quality index at `0x08106874`
  selects matching 64-byte divisor and shift rows and 128-byte multiplier
  rows. The encoder walks 64 positions two at a time. For all 64 positions
  in each of five levels the 12-bit multiplier equals two raised to the
  shift divided by the divisor, rounded to the nearest integer.
- **wintab**: a 32-bit tagged window-table stream passed (directly, through a
  1-2 hop parameter-forwarding wrapper, or through a RAM-global handoff) to
  `0x04029648`, `0x040296d6`, `0x0402961a`, `0x0806bce8` or the parser
  itself (second argument) and walked by
  `0x081ac038` using the tag word-count tables at `0x0829c7e0`, `0x082c3f8c`
  and `0x0829c928` up to a terminator (`0xf029` or `0xefff`). Also accept
  an aligned stream matching every tag and its offset in such a stream,
  including the terminator. Require at least four nonterminal tags of
  at least three distinct kinds for this inference.
  A second recognizable form (inferred) starts with a callback tag
  `0xf001` and an ID tag `0xf002`. The handlers at `0x081ac1da` and
  `0x081ac1b0` each consume one word. Require an existing function
  entry with the indicated instruction mode and a nonzero ID whose
  upper half selects a module below 64. Include a preceding `0xf000`
  mode only for values 0 through 3, as checked at `0x081ac194`.
  Walk the word counts through `0xf029`, requiring at least three
  different non-mode tags before that terminator. For example, the
  four streams selected at `0x0817ac9e`, `0x0817aea8`, `0x0817af84`
  and `0x0817afb0` each walk to 64 bytes. The callee saves the
  selected pointer at `0x08186854`. The 48-byte variant at
  `0x082a4a78` starts with ID and flag before the handler. Walk
  all tags to the same terminator and check the handler mode.
- **standard**: an object in a code segment whose exact byte layout matches a
  known format: month lengths for a common year followed by a leap year,
  FIPS-197 AES S-box, inverse S-box, and GF(2^8)
  Rcon[255]; the 257-byte ARM RVCT C-locale `__rt_ctype_table`; ITU-T T.81
  Annex K JPEG DC/AC Huffman tables (with optional libjpeg 256-byte zero-padded
  `huffval` tail), including standalone 256-byte AC value arrays
  when the 162 symbols and all 94 zeros match. The independent
  count and value loads are at `0x08106296` and `0x08106298`,
  then `0x0810629c` and `0x0810629e`. Other formats include USB 2.0
  standard Device, Configuration, and String
  descriptors at code-computed pointers (and immediately adjacent aligned
  descriptors); and the 512-byte Spreadtrum `SPRD-SECUREFLAG` header
  immediately preceding a `VLR` block.
- **wstring** / **cstring**: a NUL-terminated UTF-16LE or printable ASCII
  string referenced by a code-computed pointer (`ldr`/`adr` plus optional
  immediate `add`/`sub`) or by a 4-byte aligned pointer inside defined data or
  a newly bounded table, replacing only conflicting data stubs of at most 8
  bytes wholly inside the string. When code supplies the pointer, keep
  larger units intact and define only missing pieces as fixed-length
  byte arrays (**string_part**). For instance the address formed at `0x00011732` points
  to a format string with a separately defined suffix.
  For Thumb `adr`, add the displacement to the instruction address
  plus four rounded down to a word boundary. For example (inferred),
  `0x08226752` and `0x0822675a` form two source pointers passed at
  `0x082265e0`. The copies at `0x08225708` and `0x08225712`
  go through `0x0810ef48` to `0x00024e3c` and include the first NUL.
- **read**: the scenarios or the extra runs read it as data, as above: an
  instruction that reads no byte of code that ran, in either, read those
  bytes (a byte, halfword or word each; only the bytes of a read that lie in
  the gap). The LZMA engine reads the stream it decodes, from where it starts
  to where the decoder stops (observed: `0x0002269c` has it decode 25,275
  bytes of kern at `0x0409b0d4` at every boot);
- **copied**: a copy read it in a run: an `ldm` with writeback whose next
  instruction is an `stm` with writeback of the same registers to another
  base, or an `ldr`, `ldrb` or `ldrh` that steps its base and whose next
  instruction stores the same register to another base and steps it as far,
  on the same condition (as `memcpy`'s `0x00024d10` does), when every load from
  where the read was noted to the end of its block is such a load. What a copy reads
  is the image of what it makes; it gets data after **read**, and like it only
  where nothing ran;
- **unicode**: an instruction of a function or a word of defined data takes
  its address (refers to it without reading it), in the main program but not
  in its resources, and from there it is two or more UTF-16 letters of plain
  ASCII and a zero halfword (at an even address);
- **string**: such a reference, and printable ASCII (tabs and line ends too)
  and a zero; a single letter only if code takes it;
- **pointers**: an instruction takes it, at a word's address, and words that
  point into the program, as many as follow. A word of data that Ghidra took
  for a pointer is no evidence here: a table of halfwords can look like one.
  A second form (inferred) is an aligned run of consecutive words
  pointing to at least three distinct known functions. Each pointer
  must select the entry's instruction mode, and loose instructions
  do not qualify. Define each missing word separately. A null or a
  failed check breaks the run, so no tail is implied.
- **padding**: fewer than four zeros alone between code or data that is
  defined on both sides (including after a whole object above), up to where the
  next unit starts at an alignment they are shorter than: a word, or a halfword
  when the next unit is a Thumb instruction (as after the table behind a call
  of the switch helper). More zeros can be the end of an object;
- **fill** covers erased runs of at least 16 bytes of `0xff` and the
  separately verified zero runs described above. A zero gap alone
  does not qualify.

What resources refer to counts for nothing (they are no code, and Ghidra makes
of their bytes what it guesses), and nor does code in no function. An
instruction that reads a place reads a value there, not text. A reference to
an address below 0x10000 counts only if an instruction also reads there; else
it is as likely a number. What is left is undefined: nothing shows what it is.
`tools/gaps_report.py` sorts what is left by what is known of it: copied
elsewhere, read only by copies and checks, zeros, gone into by a function's
flow, referred to, pointed to by a word, holding a push of lr, or nothing.

### Computed calls

A computed call goes where a register says, or memory, only when it runs:
Ghidra gives an instruction that flow when it is a `blx` to a register, or a
`bx`, `mov` or `ldr` into pc right after `mov lr, pc`, and
`tools/ghidra/Stats.java` counts them. A `bl` to a function that is only a
`bx` to a register is a direct call in Ghidra's eyes and isn't counted.

`tools/indirect.py` follows the register back through the code of the call's
function, along every path (the cases of switches too), to the instructions
that set it (inferred, from the code alone). Its **kind** is what the target
is made of:

- **field**: the word at an offset in a structure that something else
  points to: a callback or a function in an object;
- **table**: an entry of a table, with an index or a step that a loop adds;
- **global**: the word at a fixed address;
- **parameter**, **returned**, **stack**: the register as the callers pass
  it, what a call before returned, a word from the stack;
- **constant**: an address in the code;
- **mixed**: several of these, by the path taken;
- **loose**: in code that no function has, which the analysis guessed and
  which never ran;
- **other**: anything else.

A call has its **targets** when the project has a call reference from it to
the start of a function. One that ran without them (in a block of the runs, or
as a call the runs logged within its program) is open, unless the runs
took it only into another program (**elsewhere**), where no reference can
go. Else its reason is
where its target begins, which only a run decides: a parameter the callers
pass, a register its function never sets (as its callers leave it), what a
call returns (r0, or r1 to r3 as it leaves them; a call of the switch helper
`switch8_r3` goes to one of its cases and changes only r3, r12 and lr), the
stack of its function,
memory at a fixed address that is written at run time (not ps, kern,
kern_data, user or iram0, which nothing writes once loaded; an address that
words of such code make is fixed too), one of several of these by the path
taken, several of them at once (one part of a sum or an address from outside
the function is enough), or loose code. A target in a constant, a word at a
fixed address in code that nothing writes, or one made of a word of a table
in such code at any depth (**table**), is no reason: it can be read, and
stays open until it is. A table's word that is only the index into memory
written at run time, or into what a call returned, the stack or a parameter,
is none of these: the target is read from there whatever the entry, and
that is its reason (`indirect.by_tables()`). So does a word loaded from two registers when one
holds a number such code makes and the other is not scaled: the number may
be where memory starts, or an offset into what the other points at.
`tools/indirect.py check` says whether every call in `docs/computed-calls.csv`
has targets or a reason.

The slice keeps to the ways the call runs on: past a conditional branch, the
condition of the side it took holds, and past a conditional return the
opposite of its condition; an instruction that can't run under that is no
writer, and a conditional one that sets the flags ran when, had it not, the
flags would say no.
`make tracks` writes each call, its kind, targets and reason (or why it is
open) to `docs/computed-calls.csv`: addresses, kinds and words only.

Where a computed call went when it ran is **observed**: `emu.py --calls FILE`
notes each site and target, and the mode of each, when a block ends in a
computed branch (`calls.py` decodes it) and the next block of that CPU mode
starts with lr pointing right after it; a return, which sets no lr, is none.
`tools/coverage.py` gathers them from the scenarios and from extra runs that
open each app of the main menu and press keys from a fixed seed (`EXTRA`),
and the build makes each target a function start of that mode, with a
reference from its site (`target` lines of `tools/ghidra/Build.java`). What
the extra runs execute is not counted as executed. `make tracks` says how
many of the calls that ran have their reference, and how many went to
another program, where no reference can go.

Where the code itself holds the target, the build makes it too (**inferred**,
from the code): when a value the slice reaches on some path is a constant, or
the word at a fixed address in ps, kern, kern_data, user or iram0, which
nothing writes, that path calls there (`indirect.from_the_code()`). `blx`, `bx`
and `ldr` into pc take Thumb from the low bit, as ARMv5 does; `mov` into pc
stays in the site's mode. A write on a condition that can't hold when the
call's does is not on its way. The target must decode, and lie where a
function may start: not inside another function, an instruction or data, and
not where code of the other mode is. Code another function has may start
one when it saves lr first and no instruction runs into it
(`indirect.pushed()`): a function doesn't run or branch into its own push,
so the other has it only by a jump, as a switch that Ghidra recovers from a
`bx` through the same table. After the rounds that find functions in
the gaps, `tools/tracks.py` lists the computed calls (`Stats.java` with
`calls`), gives `tools/ghidra/Grow.java` a `target` line for each such call,
and looks again until it finds no more, before it marks data. A table's
entries are no such target until the code shows the bounds of its index:
then every entry is (`indirect.entries()`), when each one that is not 0 is a
target. The bound is a `cmp` of the index, plus a constant, with a number,
and a branch on it without sign (`blo`, `bls`, `bhs`, `bhi`), in one line of
code after the index is set, that every way from there to an instruction
that reads the table, or that makes what such a read takes of the index,
passes on its side below the number. The index must name where it is set: a
parameter, a word loaded from the stack or what a call returned; a signed
compare is no bound. Each entry the bound lets the reads take counts as a
target of the call (**inferred**): a test after the read that keeps the call
from some of them is not followed. Where only code further away bounds the
index, `symbols/bounds.csv` gives the bound, or the reason it isn't known,
call by call, with the evidence: a function the call's code calls first that
only returns when the index is in bounds, a word of memory written at run
time, a parameter that a caller doesn't bound, or a check with sign only.

### Errors Ghidra notes

Ghidra marks where its analysis failed with an error: a flow into data, into
the middle of an instruction or into code of the other mode, into bytes that
are no instruction, into memory that isn't there, or into a long run of one
instruction. `tools/ghidra/Stats.java` lists each one of each program: where,
the instruction whose flow failed, where that one goes on after it if it is a
call, what is at the address, the modes of that instruction, of the code at
the address and of the start of its function, and Ghidra's words, which `tools/tracks.py` sorts into kinds
(`undecodable`, `data`, `instruction`, `mode`, `no_memory`, `repeated`).

`docs/errors.csv` says why each one is there: **cleared**, with the rule or
ledger row of the build that took its cause away, or **explained**, with one
of these reasons, which `make tracks` checks in the project and the runs:

- **loose**: the instruction whose flow failed is in no function and never
  ran. Ghidra disassembled it by itself, where a word of data holds its
  address, or after a jump it guessed.
- **loose_caller**: it is in a function that never ran, and only code in no
  function calls that function. What ran in flash that two programs share is
  recorded as the main program's, and counts in both.
- **after_call**: it is a call, and the error is where it goes on after it,
  in data or at the start of another function: the compiler took the callee
  for one that doesn't return.
- **mixed**: it is in a function that never ran and that has code of both
  modes on that flow: the instruction is of the other mode than the start of
  its function, or the code at the error is, in the same function: Ghidra
  put code it disassembled in one mode into a function of the other.
- **image**: it is in what the first boot stage copies to run elsewhere
  (the table at `0x00004ccc`, "Boot stages"). That is boot1's code, read at
  its address in the flash, where it never runs: a call or jump relative to
  pc that leaves the copy leads elsewhere than when it runs.

A line is for the errors of its kind at its address. An error without a
line, or whose reason doesn't hold, is open; a cleared one
that Ghidra notes again is open too. `make tracks` prints, for each program,
the errors by kind and how many are cleared, explained and open, and the
lines of the file that don't hold; `docs/tracks.json` keeps the counts.

### The compiler's runtime and the C library

The ARM compiler's runtime and C library are linked into the firmware like
any other code. `symbols/runtime.csv` (division, 64-bit arithmetic,
floating point, the switch helper, the scatter-load and its handlers) and
`symbols/libc.csv` (memory and strings, `setjmp` and `longjmp`) name them by
what they do (**observed**): `tools/runtime.py check` maps the main
program's segments into a CPU of its own, runs each helper on inputs chosen
there and compares what it returns and writes with what its name says.
Nothing else of the firmware runs, and the inputs are made up.

- A name of the ARM run-time ABI (`__aeabi_uidivmod`) or of the C library
  (`strlen`) is used only where the helper does all of what that one must
  on every input tried, the edges among them.
- `_ftz`: the soft floating point here takes a subnormal number, in or out,
  for a zero of its sign; otherwise it rounds as IEEE 754 does to nearest.
  It is not the ABI's, so `dadd_ftz` and not `__aeabi_dadd`. Its conversions
  to and from integers are exact and keep the ABI's names.
- `dcmp_flags_ftz` and the like set Z and C as the ABI's `__aeabi_cdcmple`
  does, and keep r0 to r3 when both operands are finite; when one is
  infinite or a NaN they may change them (r0 and r1 were seen to change),
  which the ABI's don't.
- Every call is held to the procedure call standard: r4 to r11 and sp come
  back as they were, the return goes back to an ARM or a Thumb caller in
  its state, and nothing is stored but where the name says (the stack
  below sp aside), each store as the CPU makes it. The scatter-load's
  handlers and the scatter-load itself needn't keep r4 to r11.
- Division by 0 isn't checked: the ABI's helpers call its hook then, which
  isn't modelled.
- `_boot1`: the first stage's own copy in its flash; `_2`: a second copy of
  the same code.
- Unicorn doesn't fault on unaligned words as the ARM926EJ-S does, so which
  of two copies is `__aeabi_memcpy` and which `__aeabi_memcpy4` is read from
  their code (**inferred**): only the first aligns its destination.

Thin wrappers of the firmware's own that behave like these are not the
library's, and don't get its names: `memset_or_none` at `0x0400c038` returns
0 for no bytes, and `memcpy_or_none` at `0x0400b374` does the same for a copy.
The veneers that lead to a helper are Ghidra's thunks of it and show its name.

The rest of the library, in `symbols/clib.csv`, was read in the code and not
run on inputs (**inferred**): formatting, scanning, numbers as text, random
numbers, sorting, files. These have names of ours that say what they do, so `format_text` at `0x00023db0` and not `sprintf`; the row says which
function of the library does as much. Its files lead nowhere: opening one
gives handle 0, writing drops every character (`0x00022e72`) and exit is an
assertion (`0x00022e74`).

## ThreadX

The kernel is ThreadX, with a layer of the firmware's own above it that
wraps its services. `symbols/threadx.csv` names the kernel's services, the
functions inside it and its variables; `symbols/os.csv` the layer above.
`threadx.py` reads all of what follows from the RAM, for `--tasks` and the
`t` key of the live window. Everything here is **observed** in the kernel's
code unless it says otherwise; the names are those of ThreadX's published
interface, given by what each function does.

**Services.** Each is there twice, as in ThreadX: a `_txe_` function
checks the arguments and the caller, returns an error for bad ones, and else
goes on to the `_tx_` one. The checks tell the services apart, since each
kind of object starts with an ID of its own and has an error of its own.

| Object | ID | Size | First, count | Linked at | Create | Others |
|---|---|---|---|---|---|---|
| thread | `0x54485244` | 0xbc | `0x042f8c7c`, `0x042f8c80` | +0xa8 | `0x04009dcc` | delete, resume, suspend, terminate, sleep, priority change, info get |
| timer | `0x4154494d` | 0x30 | `0x042f8ca8`, `0x042f8cac` | +0x28 | `0x0405b9b4` | delete, activate, deactivate, change, info get |
| queue | `0x51554555` | 0x38 | `0x042fc46c`, `0x042fc470` | +0x30 | `0x0405c9fc` | delete, send, receive, info get |
| semaphore | `0x53454d41` | 0x1c | `0x042f9eb4`, `0x042f9eb8` | +0x14 | `0x0405d014` | get, put, info get |
| mutex | `0x4d555445` | 0x2c | `0x042f9eac`, `0x042f9eb0` | +0x24 | `0x0405c6b0` | delete, get, put |
| event flags | `0x4456444e` | 0x20 | `0x042f9ea4`, `0x042f9ea8` | +0x18 | `0x0405c2f8` | delete, get, set |
| byte pool | `0x42595445` | 0x48 | `0x042fc464`, `0x042fc468` | +0x2c | `0x0405c064` | delete, allocate, release |

The objects of a kind form a ring: the first word is the next object, the
one after it the one before. Block pools, the eighth kind that ThreadX has,
aren't used: of them only the initializer is there (`0x04032098`), and it is
known by its place among the others (**inferred**).

**Control blocks**, after the ID at +0. "Waiting" is the first task that
waits for the object and how many do; they are linked at +0x90 of the task.

| Object | Fields |
|---|---|
| thread | +4 times it was given the CPU, +8 stack pointer when it last stopped, +0xc/+0x10/+0x14 stack start, end, size, +0x18/+0x1c time slice left, whole, +0x20/+0x24 ready list, +0x28 name, +0x2c priority, +0x30 state, +0x34 to be suspended once it stops waiting, +0x38 being suspended, +0x3c preemption threshold, +0x40 its priority's bit (8 words), +0x60/+0x64 entry, argument, +0x68 timer for its timeout, +0x88 cleanup for when it stops waiting early, +0x8c object it waits for, +0x90/+0x94 waiting list, +0x98 to +0xa0 what it wants of the object, +0xa4 status it gets, +0xb8 lowest stack pointer the switches saw |
| timer | +4 name, +8 deadline while started, else ms left, +0xc period or 0, +0x10/+0x14 function, argument, +0x18/+0x1c list of started timers (0: stopped) |
| queue | +4 name, +8 words in a message, +0xc capacity, +0x10 messages in it, +0x14 room for more, +0x18/+0x1c memory start, end, +0x20/+0x24 where to read, write, +0x28/+0x2c waiting |
| semaphore | +4 name, +8 count, +0xc/+0x10 waiting |
| mutex | +4 name, +8 how often its owner took it, +0xc owner, +0x10 priority inheritance, +0x14/+0x18 the owner's own priority and threshold, +0x1c/+0x20 waiting |
| event flags | +4 name, +8 flags, +0x10/+0x14 waiting |
| byte pool | +4 name, +8 bytes free, +0xc pieces, +0x10 first piece, +0x14 where to search, +0x18/+0x1c memory start, size, +0x20 who searches, +0x24/+0x28 waiting, +0x38 the fewest bytes ever free (all ones before the first allocation), +0x44 the size from which a request that can't wait is served from the end |

**States** of a task (+0x30), by the code that stores each: 0 ready
(`0x04009b30`), 1 completed (`0x040313f0`), 2 terminated (`0x0405bd0c`),
3 suspended (`0x0405bcbc`), 4 sleeping (`0x04031428`), and waiting for a
queue 5 (`0x0405cb80`, `0x0405cdec`), a semaphore 6 (`0x0405d064`), event
flags 7 (`0x0405c404`), memory 9 (`0x0405bf6e`) or a mutex 13
(`0x0405c7b8`). No code was found that stores another.

**Scheduling.** `0x042f8c74` is the thread that runs, 0 for none, and
`0x042f8c78` the next to. Priority 0 is the most urgent. `0x0408116c` waits
for a next thread and loads its registers; a thread gives the CPU away in
`0x040812e0`, and an interrupt that made a more urgent one ready does it for
the thread it interrupted in `0x04080fa4`. `0x042f8c94` counts nested
interrupts, and is `0xf0f0f0f0` until the scheduler starts, about 1.7 s after
reset in the emulator. The switches check that the first word of a stack
still holds its filling (`0x5a` bytes, put there by `0x04009dcc`), so what is
left of the filling tells how much of a stack was ever used.

**Time.** There is no tick. Deadlines are in ms, in the time that
`0x0001ab38` returns: the chip's counter (`0x8100300c`) plus the word at
`0x042f8cb4`. The started timers, those inside the threads among them, are
in a list by deadline at `0x042f8cb0`. `0x0001ab24` sets the hardware timer
for the first; when it runs out, `0x04081118` wakes the thread of the timers
(`0x04309fa4`), whose entry `0x04009c6c` calls their functions and suspends
itself again. Before a deadline would overflow, `0x0001ab46` moves all of
them, and the offset, back.

**The layer above.** `0x00018da0` and `0x0001970a` create most threads: a
block of 0x124 bytes with a magic word, `0x20021201` for a thread with a
number up to 100 in the table at `0x04317e44` and `0x20021202` for one whose
id is its block's address plus 0x1000; the id; the thread at +8; its queue at
+0xc4 and event flags at +0xfc. Threads talk by signals: `0x00019340` puts
the address of one, id first, into the queue of the thread with that id, and
`0x00018c68` waits for the next. A thread can't delete itself, so
RTOS_Manage (id 100) does that for it. docs/MESSAGES.md maps the signals: who sends
which to whom.

**Memory.** `0x0400beca` makes two byte pools, Static Space (`0x043170e4`)
and System Space (`0x0431712c`), and three heaps, Base, App and ISR. A heap
starts with a header of 0x44 bytes: magic `0x5045414b`, size, the allocator's
state, a name of up to 35 bytes at +0xc, 1 or 2 at +0x30 for one inside
another, the list of those at +0x34 and its own list at +0x3c, whose head is
`0x042f9ed0`. The allocator is of the dlmalloc family (**inferred**, from its
bins and pieces): a piece has its size at +4, with bit 1 set while in use.
A small request goes to a heap, which gets another inside it (Child MSpace)
once full, a large one to System Space (`0x0400b9f4`).

## Assertions and faults

`symbols/fault.csv` names what follows; `faults.py` reports it.

**One end for all** (observed). Every failed check and every CPU fault the
firmware can't serve ends in `0x00011e76`, with a message, a source file, a
line and one more text in r0 to r3, each of which can be 0. Two functions
call it:

- `0x00013b08`, for the checks that have a message, file and line. There are
  about 100 calls of it: the kernel's wrappers and the memory functions, which
  add ThreadX's error, and a few protocol tasks.
- `0x000120f0`, which zeroes all of them. About 5,400 calls: only the call
  itself says what went wrong.

It holds off interrupts, says and keeps what it was given, and unless the log
setting is 1 (`0x0400c648`; it isn't in this phone) restarts it: `0x04004320` leaves a code for
the next start, with `0x042f9004` at 1 as here, and `0x00010e0c` starts the watchdog with 2.4 ms to go. The
branch to itself at `0x00012022` behind that is never left.
With the log setting at 1 it offers a menu over the second serial port
instead (observed: `assertion` of `tools/drivers.py`; "UARTs" has how to get there). When that port is closed, the
menu waits there in silence. The table at
`0x00028c40` has 72 bytes for each command, the text that begins with its key,
the function and whether it may run by itself. The commands print the threads,
stacks, calls and kernel objects, read and write memory, and send all memory
as one file (`0x00014c96`).
If something in it fails in turn, it starts again inside itself: with
`0x82000004` stuck at 0 it did so 7,000 times, and the run ended in aborts that
didn't stop.

**CPU faults** (observed). The vectors of `0x00010400` store the registers at
`0x04308ffc` and, with `0x00026f18`, sp, lr and SPSR of every CPU mode from
`0x04309044` on, then jump to a function for each kind, `0x00013b12` to
`0x00013b5e`, that calls `0x00013b08` with a message for the kind and a line
of its own file. So the file and line of a CPU fault say nothing about where
it was. The two aborts try to page the address in first: `0x0001847c` calls `0x000120f0` for an
instruction outside the paged memories, and no message says that it was a jump
to a wrong address.

**Waits.** The drivers wait for the hardware in loops, some of them without a
limit: with bit 0 of `0x8200135c` stuck at 0, the charger's task stays in
`0x00017a64` for ever (observed). Such a loop is recognised by what the
peripherals are asked meanwhile. The CPU doesn't sleep, and nearly all reads
are the same few registers, by the same instructions at the same depth of the
stack, with the same values. In forced waits they were 97 to 99 % of the reads
(sampled); in runs that work never more than 42 %, over at most 2.1 s
without sleep. But a wait can have a time limit: started by the charger, the
phone waits 15 s for a PC on its USB port (`0x040263cc`) if the data lines look like
one, just as busy with one register, and is awake for 17 s (observed, before the
lines had a model). So the emulator stops at 75 % over 30 s, and
reports a wait of 3 s or more that the run ends in without calling it endless.
The CPU's registers don't tell a loop: the read of a PMIC register
(`0x00015272`) leaves the time in them. What isn't recognised is a task that sleeps between two reads, as
`0x0402b476` does, because a task that looks after something for ever does
the same.

**Calls.** The code keeps no frame pointer. `faults.py` finds the nearest push
of lr before a place, works out from the instructions between them where on
the stack the return address is, and takes it only if a call is right before
where it goes. The function that call names is the frame's. When a frame can't be
worked out this way, the next return address up the stack is taken, and
marked `?` unless its call names the right function.

## Peripherals

| Block | Address | IRQ | Module |
|---|---|---|---|
| Interrupt controller (2 banks) | `0x80000000`, `0x80001000` | | `irq.py` |
| Timers (32 kHz / 26 MHz) | `0x81000000`, `0x81001000` | 4, 6, 7 to 9, FIQ 5 | `irq.py` |
| ms counter and its alarm | `0x81003000` | FIQ 24 | `counter.py` |
| Bus monitor | `0x20400000` | FIQ 27 | `busmon.py` |
| PSRAM controller | `0x20000000` | | `psram.py` (the chip's mode registers) |
| SPI flash controller | `0x20a00000` | | `sfc.py` |
| LZMA decompressor | `0x20e00000` | 45, never raised (below) | `lzma_engine.py` |
| SD host controller | `0x20700000` | 40 | `sdio.py`, `sdcard.py` (a test card) |
| JPEG decoder + colour converter | `0x20200000`, `0x20210000` | 38 | `jpeg_hw.py` |
| Image rotator | `0x98000400` | the DMA's, 31 | `rotator.py` |
| LCD controller | `0x20d00000` | 22 | `lcd.py` |
| SPI1 (LCD panel bus) | `0x69000000` | 26, never on | `lcd.py` |
| Keypad | `0x87000000` | 12 | `keypad.py` |
| Digital EIC (debounced inputs) | `0x8a001000` | 11 | `eic.py` |
| Its lines that wake the chip for a UART | `0x8a001080` | 0, never raised ("Digital EIC") | `eic.py` |
| ADI bus to the PMIC | `0x82000000` | | `adi.py` |
| PMIC (SC1161): RTC, EIC, ADC | `0x82001000` (via ADI) | 36 | `pmic.py`, `adi.py` |
| PMIC's watchdog | `0x82001040` (via ADI) | | `watchdog.py` |
| DSP shared memory / mailbox | `0x30000000` | 21, FIQ 21 | `dsp.py` |
| DMA controller | `0x20100000` | 31 | `dma.py` |
| GPIO | `0x8a000000` | 10 | `gpio.py`, `lights.py` (torch) |
| SIM interface | `0x89000000` | 17 | `sim.py`, `simcard.py` (made-up cards) |
| UARTs | `0x83000000`, `0x84000000` | 18, 19 | `uart.py` |
| eFuse (ADC calibration) | `0x82002000` | | `efuse.py` |
| Voice-band codec | `0x82003000` | | `audio.py` (FIFOs), `codec.py` (gains, filters, vibration) |
| Audio control (the DAC's rate, the ramp) | `0x8a002000` | 16 | `audio.py` |
| FM tuner | `0x88002000`, `0x8d000000` | 44 | `tuner.py` (with made-up stations) |
| Global registers: resets, clocks, sleep | `0x20500000`, `0x8b000000` | | `syscon.py` |

The blocks with no device model are under "Blocks without a model".

**Line 45** is the decompressor's own: `0x00022850`, which resets the engine,
registers `0x000227f8` for it and turns it on, and that handler looks at the
engine's masked status, bits 16 to 20 of `0x20e00008`. It never comes, since those
need the enables in bits 0 to 4 (inferred). Only `0x00022678` sets one, only
`0x00020eac` calls that, and only for a job with 0x8000 at `+0x24`. Jobs are made in
two places, for a page (`0x00018848`) and for the kernel (`0x00022a38`), and both
put 0 there. Observed: in the runs nothing but 0x1f00 is ever written to the bits
that clear and enable. The firmware waits for bit 24 instead, for up to 10 s and with
interrupts off for the kernel (`0x000226ec`). If the line did come it would stop
the phone, as nothing sets the function that its handler calls
([DRIVERS.md](DRIVERS.md)). The model raises it as soon as an enabled bit is set.

Interrupt controller banks: `+0x00` masked status, `+0x04` raw, `+0x08`
enable (write 1 to set), `+0x0c` disable. The same for FIQs: `+0x20` masked
status, `+0x28` enable, `+0x2c` disable (observed: `0x0001669c` reads the
first, `0x000115e4` and `0x000115ec` write the others). The driver turns a line
off on the one side when it turns it on on the other (`0x000166d6`,
`0x000167bc`). Lines 21 and 24 are on as FIQs in every run, 21 as an IRQ too
(`0x040099f8`; observed). Two models raise a FIQ: the alarm of the ms counter and the bus monitor. The cases of
`tools/drivers.py` raise others. A FIQ goes before an IRQ and masks both, as in every ARM core. IRQ n is
bank n / 32, bit n % 32. The kernel's handler table (RAM `0x42f90f0`) has
24-byte records: id, bank, bit mask, handler, callback, default;
[DRIVERS.md](DRIVERS.md) has the handlers, and what they hand on to.
PMIC interrupts arrive on line 36 and are split by the source bits in
`0x82001020` into virtual lines 66 (RTC) and 69 (EIC).

### PMIC (through the ADI bus)

Reads go through the ADI: write the register offset to `0x82000008`, read
`0x8200000c` (offset << 16 | value).

- Chip id `0x82001400`/`04` = `0xa000`/`0x1161`.
- Interrupts: each source has a bit in `0x82001028` that lets it through
  (flash `0x166d6`, `0x1674a`), and shows in `0x82001020`.
- ADC `0x82001300`: bit 0 on, bit 1 starts; channel register `+0x04`
  (channel | `0x20` scale | `0x40`), result `+0x4c`, done `+0x5c` bit 0, which
  writing 1 to `+0x54` clears. Nothing switches it on before the first
  conversion of a start, which so takes 2 ms until the driver gives up, sets
  it up (flash `0x179b2`) and tries again (observed in the emulator; that it
  doesn't convert while it is off is *inferred*). Register value `0x62` is the battery
  voltage (mV = 690 + 1.25 × raw, must be ≥ 3380 to boot); `0x60` is a
  periodic check (flash `0x1b636`) whose converted value must stay in
  985..1058, else the phone shows a warning and powers off after 3 s. It
  is probably the battery temperature (*inferred*).
- RTC: counters `0x82001180`..`8c` (seconds, minutes, hours, days since
  2000-01-01), set registers `0x82001190`..`9c`, alarm registers
  `0x820011a0`..`ac` (same fields), interrupt enable `0xb0`, status `0xb4`
  (bit 1 = minute tick, bit 4 = alarm, bits 8-11 = time set done, 12-15 =
  alarm set done), clear `0xb8`. The driver waits for the set-done bits
  (flash `0x16e12`) and stops the phone with an assertion when they don't
  come. The alarm fires when the counters reach the alarm registers; the
  handler (flash `0x16cbe`) clears its enable bit and passes it on as MMI
  event `0x72`, which shows the alarm screen. At boot the firmware programs
  the next alarm saved in its settings, or a time long past.
- Backlights (fpdoom's `ANA_WHTLED_CTRL`): `0x8200153c` is the screen, bit
  0 = off, bits 1-4 = level (Intensity 1-7, default 4); `0x82001540` is
  the keypad, bit 11 = off, bits 12-15 = level. Both step through their
  levels 10 ms apart when switched.
- The RTC's spare word is read at `0x820011d0` and written at `0x820011d4`
  (flash `0x17028`). Its high byte must be `0xbb` or boot resets the clock to
  2023-01-01 (flash `0x1727c`); the low one is `0xa5` with an alarm set, `0xa4`
  without.
- EIC `0x82001200`: data `+0x00`, for the lines switched on in `+0x04`,
  polarity `+0x14`, enable `+0x18`, raw `+0x1c`, masked `+0x20`, clear `+0x24`,
  trigger `+0x28`, and from `+0x40` on a word for each line with how long it has
  to keep its level (low 12 bits, ms; bit 14 on). A line interrupts once for
  each trigger, when its level has been that of its polarity for that long; the
  handler (kern `0x403e4b0`) triggers it again (*inferred* from the driver, and
  from Linux's for later chips of the family). Inputs: bit 0 = charger, 200 ms,
  bit 1 = power key (pressed = 1), 50 ms, bit 8 = battery present, 100 ms.
- Watchdog `0x82001040`, at 32,768 Hz: time to load, low and high half `+0x00`
  and `+0x04`; control `+0x08`, bit 0 interrupt, 1 runs, 3 restarts the chip at
  0; clear `+0x0c`, interrupt `+0x10`; all behind a lock, `0xe551` in `+0x20`;
  the count at which it interrupts `+0x2c` and `+0x30`, 4 s
  (flash `0x20c00`, `0x20cc0`). It starts with 20 s (`0x17932`), and the watch
  over the tasks gives it 8 s every 3 s (kern `0x403c046`). The firmware also
  restarts the phone with it (`0x17950`).
- After a restart by the watchdog, the PMIC keeps `0x82001568` and `0x82001570`
  and clears `0x8200156c`: with all three at the running mark before, the
  firmware takes just that for one (flash `0x111da`), and starts without the
  power key. It also runs code that it left in the PSRAM, which so keeps its
  contents (observed in the emulator: it crashes there with an empty one).
  Other causes are bits 7, 11 and 12 of `0x82001574`; bits 14 and 15 of
  `0x82001578` clear the last two (flash `0x110a8`, `0x110f2`, *inferred*).
- Slow clock `0x82001080`: measures it against 3.25 MHz over a number of its
  cycles and divides it down to 32,768 Hz (flash `0x17e0a`). The rate of the
  fast clock is *inferred*: only with that one does an exact slow clock give the
  divider 1 (`0x17c90`). The emulator has the result at once; the 65,536
  cycles that the firmware asks for would be about 2 s.
- Supplies, by number, from the tables at `0x43027ec` and `0x43028dc` (observed):
  the power-down bit, and where the voltage is set, in steps of 10 mV (6.5 mV
  for `0x0f`):

  | Supply | Power-down | Voltage | At first |
  |---|---|---|---|
  | `0x06` | `0x82001418` bit 4 | `0x820014a8` | 1.10 V |
  | `0x0a` | `0x82001448` bit 0 | `0x82001444` | 1.80 V |
  | `0x0b` | `0x82001454` bit 0 | `0x82001450` | 1.80 V |
  | `0x0e` (USB, kern `0x402a92c`) | `0x8200147c` bit 0 | `0x82001480` | 3.30 V |
  | `0x0f` | `0x8200149c` bit 0 | `0x820014a0` | 1.80 V |
  | `0x1d` | `0x82001460` bit 0 | `0x8200145c` | 3.00 V |
  | `0x1e` (fuses, flash `0x214b0`) | `0x82001438` bit 0 | `0x8200143c` | 2.80 V |
  | `0x1f` | `0x82001484` bit 0 | `0x82001488` | 1.80 V |
  | `0x21` | `0x82001418` bit 2 | `0x82001498` | 1.80 V |
  | `0x23` | `0x82001418` bit 1 | `0x82001468` | 2.80 V |
  | `0x28` | `0x82001544` bit 8 | `0x82001544` low byte | 3.00 V |
  | `0x29` | `0x82001418` bit 3 | `0x82001490` | 1.80 V |
  | `0x2a` | `0x8200146c` bit 0 | `0x82001470` | 3.30 V |
  | `0x2e` | `0x82001418` bit 5 | `0x82001478` | 1.80 V |

  "At first" is what the driver takes for the present voltage before it has
  set any, so what the register holds after power-on (*inferred*). It steps from
  what it reads there to a new value, 0.5 ms a step (flash `0x1f3fa`): from 0
  instead, the start took 84 ms longer.
- `0x82001414` holds blocks in reset, a bit each: 1 RTC, 2 watchdog, 3 EIC,
  4 PWM, 5 ADC, 6 codec. `0x82001408`, `0x8200140c` and `0x82001410` switch
  their clocks. What a reset of the codec undoes is not known; no code would
  notice.
- Codec, `0x82001380` to `0x820013d4` and `0x820012b0`: supplies, paths, gains and
  its calibration (kern `0x402b1f0` to `0x402bfa0`; "Sound").
- Charger, `0x82001550` to `0x8200155c`: "Battery and charger".

The registers that are plain storage, with what each is for, are in
[`registers/pmic.csv`](../registers/pmic.csv).

### Timers (`0x81000000`, `0x81001000`)

Six, 0x20 apart, three in each block: 0, 1, 3 and 4 count at 32,768 Hz, 2 and 5
at 26 MHz (observed: the table at `0x042fc12c`). `+0x00` time, `+0x04` count,
`+0x08` bit 7 runs and bit 6 repeats, `+0x0c` bit 0 lets it interrupt and bit 3
clears. Timer n is line n + 4: observed for 0, 1, 2 and 5, whose lines
`0x000174fa` registers; inferred for 3 and 4, from the names at `0x0002a1b0`.

`0x0001ed34` sets up all six and turns lines 4, 6 and 9 on (observed). Only three
ever run:

- **0** is the kernel's: `0x000148c6` starts it for the next deadline.
- **1** counts freely from the start (`0x0001ed34`), without its interrupt.
- **2** is for waits below a ms (`0x000176ec`), with line 6 off.

**Timers 3 to 5 never fire, so line 9 never comes.** The bit that starts a timer
is set by `0x00020284` alone, which is reached only through the table at
`0x042fc110`, from four places: `0x00017622`, `0x000176ec` and the two in
`0x0001778e`. The last goes on with a timer that has just run out. The second is
for timer 2. The first gets timer 1 from `0x0001ed34`, and from `0x00020168` the
timer that its only caller, `0x000148c6`, sets to 0. Their interrupts are off too:
`0x000201d4` clears bit 0 of `+0x0c` for them. Observed: in the scenarios and the
extra runs of `tools/coverage.py`, both bits stay clear and none of the three
fires. Inferred: that there is no other way, from a search of all programs. The
model has the three all the same: the case `timers` of `tools/drivers.py` has the
firmware start timer 5, and its handler gets line 9.

### The ms counter and its alarm (`0x81003000`)

| Register | |
|---|---|
| `+0x00` | the alarm's time, in ms of the counter |
| `+0x04` | counts at 32,768 Hz (the rate is a guess); read by `bootrom:0x00001f7c` and `boot1:0x400031fc` |
| `+0x08` | bit 0 turns the alarm on, writing 1 to bit 3 clears its interrupt, FIQ 24 |
| `+0x0c` | counts ms; read by `0x000176b6`, `0x00002a24`, `0x040c124c` and `0x040c5374`, until two reads agree |

These four are all there is, as far as the firmware goes (observed: no other address of the page
is used in the scenarios; inferred: none elsewhere, from every place in the
programs that makes an address of this page). The dump after a crash (`0x00014a3c`) reads them too.

**The alarm** watches over the tasks. `0x00022c60` registers its FIQ and turns it on, and
`0x00022c96` sets a time, with a function to call; `0x00022ce6` turns it off and clears it.
`0x0403c06e` sets it 18 s ahead at the start, and `0x0403c000`, which the thread
of the timers runs every 3 s, to 6 s from then (observed). If that thread hangs, the handler
`0x00022c48` calls `0x0403bff8`, which is an assertion. Observed in the emulator, with the case `hang` of
`tools/drivers.py`, which stops that thread: FIQ 24 comes 6 s after the alarm was last set, the assertion
follows, and the watchdog restarts the phone. In the scenarios it never goes off, and is
never nearer than 2.9 s (observed).

Inferred: it goes off when the counter comes to the time, not as long as it is past it. The
handler clears the interrupt with 9 and so leaves the alarm on, with a time that is
over: otherwise it would come back at once. Not known, and a decision of the model (`counter.py`): a time that
passes while the alarm is off is forgotten, and `+0x08` shows the interrupt in bits 1 and
2, as the timers' `+0x0c` does. The firmware never looks at those bits.

The counters are read 0.7 to 1 million times in each scenario (observed), so C answers for them
(`blockclock.c`), and counts the reads for the report and the progress page. The alarm's
registers go through Python like any other. The flash controller is the only other block that C answers for
(`sfcregs.c`), and it counts its accesses too: the scenarios touch the same registers with `--slow`, where
Python sees every access, as without (observed).

### Bus monitor (`0x20400000`)

It watches the writes to a range of addresses, and interrupts when one brings a value of a certain
range (`busmon.py`):

| | |
|---|---|
| `+0x00` | bit 0 on, bit 28 its interrupt on, bit 31 it interrupts, by FIQ 27, until a 1 is written to bit 29 (`0x0001aea0`, `0x0001ae1c`) |
| `+0x04` | what to watch for: bit 0 always, the kind from bit 1 on, more in bits 4, 5, 16 and 17 (`0x0001aea0`) |
| `+0x08`, `+0x0c` | the first and the last address |
| `+0x10`, `+0x1c` | always 0 (`0x0001552c`) |
| `+0x14`, `+0x18` | the lowest and the highest value |
| `+0x20`, `+0x24` | the address of the hit and what was written, kept by `0x0001ae1c` |

Bits 2 to 5 of `0x205000b0` choose the bus it watches.

It has one use. Layer 1's task turns it on as the last step of its start (`0x0402cd44`,
`0x0402f544`; observed in every run) for the halfword at `+0x23e` of the memory shared with the DSP:
the place in the ring of 26 frames that the DSP is at ([DSP.md](DSP.md)). It writes 3 to `+0x04`,
that address twice, and 0, 26, 0xffffffff and 0 from `+0x10` on. A hit calls `0x0402f53c`, which is
an assertion, so the phone restarts instead of going on with a frame that isn't there. Observed in
the emulator, with the case `dsp-place` of `tools/drivers.py`, in which the DSP says that it is at
place 26: FIQ 27 comes, the handler reads the address and 26, the assertion follows, and the
watchdog restarts the phone. With the places 0 to 25, which are all that the scenarios have, nothing
happens. Every assertion turns the monitor off (`0x00011032`, observed).

Inferred: that `+0x14` and `+0x18` are the wrong values' range, as no other reading of the four
words lets 0 to 25 pass and catches 26; that the kind 1 is a write; that a halfword is compared as a
number, wherever in the bus's word it goes by; and from the handler, what bits 28, 29 and 31 do. Not
known: what the two words that are always 0 and the other kinds do, as nothing calls `0x0001552c`
but `0x0402f544`, nor anything but that calls `0x0001aea0` (from a search of all programs). The
model watches nothing with other values there, and says so in `unmodelled.log`. Nor is it known
which bus carries whose writes: the model takes the DSP's and the ARM's. Its decisions: the first
hit stays until it is cleared, others until then are lost, and bit 29 reads 0.

### Digital EIC (`0x8a001000`)

The same block as the PMIC's EIC ("PMIC"), with the same driver (`0x0403e1f6` to
`0x0403e6a8`), so one model has both: a line shows its level when its bit in
`+0x04` is set, and interrupts once for each trigger through `+0x28`, after it has
kept its level for the time in its word from `+0x40` on. Input 1 is headset detect,
active low (low = plugged in), with 200 ms (observed). A headset so counts
200 ms after it went in; before, the emulator said so at once.
The kernel's input table (RAM `0x430a060`, 16 bytes per logical input:
id, type, active level, line, callback) maps logical inputs to EIC lines;
the line numbering is the controller list at flash `0x2d108`
(`0x8a001000` lines 0-15, PMIC EIC 16-31, then three 8-line groups).

**Line 0**, "SPECIAL" in the firmware's table of names, belongs to the first of those groups, at
`0x8a001080`, inputs 0x20 to 0x27. Its 8 lines have no debounce:

| Register | | Evidence |
|---|---|---|
| `+0x00` | a bit turns a line on | `0x0403e1f6` |
| `+0x04` | raw status; the firmware never reads it | Linux |
| `+0x08`, `+0x0c` | masked status, and 1 to clear | `0x0403e2b2`, `0x0403e238` |
| `+0x10` | the level that interrupts: 0 for high, 1 for low | `0x0403e5ae`; which is which also from Linux |
| `+0x14` | a mode, left at 0 by its only user | `0x0403e6d2` |

Linux's public driver for later chips,
[gpio-eic-sprd.c](https://github.com/torvalds/linux/blob/master/drivers/gpio/gpio-eic-sprd.c), has the
same registers for what it calls the latch EIC. The layout that `0x0403e5ae` uses for the groups at
`0x8a0010a0` and `0x8a0010c0` is that of its async and sync EIC.

The lines (from the code, `0x0402a3a6`, the only one that opens any, by `0x00020bba`):

| Line | Input | For | What it calls |
|---|---|---|---|
| 0 | 0x20 | UART 0, with 1 at `+0x20` of the settings | `0x0402a38e` notes that UART 0 keeps the chip awake |
| 1 | 0x21 | UART 0, with 4 there | `0x0402a38a` does nothing |
| 2 | 0x22 | UART 1, with 1 there | `0x0402a372`, as for line 0 |
| 3 to 7 | 0x23 to 0x27 | nothing | |

All three wait for the low level. That lines 0 and 2 are the ones the UARTs receive on, which a start bit
pulls low, is inferred; what line 1 is, isn't known.

Line 0 never comes in this firmware (inferred, from a search of all programs), though `0x0403e520` turns
it on. An input is only opened if the UART's settings have 1 at `+0x1c`. A UART is opened through
the table at `0x0002ca0c` (`0x000203f6`), which only `0x04005c7e` uses (`0x0402705e`), and that writes 0
there, whatever opens the port. The other way to turn a line on, `0x00020b52`, gets its inputs from the
table at `0x04098b48`, and the five in use are all below 0x20. `0x00020b0c`, which turns one on or off, is only
called to turn these off (`0x0402a48e`). Nothing opens an input of
the two other groups, 0x28 to 0x37, either; one that interrupted would stop the phone, as `0x0403e2e8` asks for
its level, and `0x0403e292` has an assertion for that.
Observed: in the scenarios, the extra runs of `tools/coverage.py` and the other cases of
`tools/drivers.py` nothing reads or writes `0x8a001080` to `0x8a0010dc` but `0x0403e2e8`, which looks at the
status of the other two groups when a headset comes or goes. The model has the 8 lines all the same: the case
`eic` has the firmware open both UARTs with 1 at `+0x1c`, and its handler gets line 0 for each of the three.

### Keypad (`0x87000000`)

`+0x08` raw interrupt: bits 0-3 key down in slot 0-3, bits 4-7 key up;
`+0x10` clear; `+0x2c` key status, one byte per slot: bits 0-2 =
keymap index / 5, bits 4-6 = index % 5. The keymap is 40 key codes,
`*` 6 9 # · 2 5 8 0 · 1 4 7 3 · call lsoft left up · select down right
rsoft. The red key is the power key on the PMIC EIC.

`+0x00`: bit 0 switches it on (`0x0001f0b0` clears it); a bit from 8 on for each
index / 5 and from 16 on for each index % 5 that the keymap has a key for
(`0x0001efd8`; observed: `0x000f1f05`). Each stage of the boot resets the block, clears its
interrupts and switches it on again, and then looks whether the download key
is held (`0x00000988`, `bootrom:0x00002080`). So the controller has to find a key again
that is down when it is switched on (inferred). `+0x1c` and `+0x28`, how long
a key has to hold and the clock for it, are plain storage: the emulator's keys don't
bounce.

### Display

The panel is an ST7735-style controller on SPI1. The LCD controller (`0x20d00000`)
puts an image layer and three OSD layers together, and sends the picture to the panel
or to memory. The MMI draws in software into an RGB565 framebuffer (`0x0415fb00`) shown
through OSD layer 1, and refreshes partial windows.

**SPI1** (`0x69000000`). The offsets and bits are those of Linux's public driver for
later chips, [spi-sprd.c](https://github.com/torvalds/linux/blob/master/drivers/spi/spi-sprd.c),
wherever the firmware shows them:

| Register | | Evidence |
|---|---|---|
| `+0x00` | a word out, and the one that came for it | `0x0002210a` |
| `+0x04` | the clock's divider, less one | `0x04078026` |
| `+0x08` | bits 2 to 6 the bits in a word, 0 for 32; bits 8 to 11 the chip selects, low when chosen, bit 8 the panel's | `0x00022016`, `0x00022032` |
| `+0x0c` | bit 12 receives, 13 sends | `0x04078e14` |
| `+0x10` | bit 6 has the DMA serve the port | `0x04078432` |
| `+0x18` | bit 9 receives the number in bits 0 to 8 without sending | `0x040781c4` |
| `+0x20`, `+0x24`, `+0x28` | interrupts: enable, clear, raw; bit 8 all sent, 9 all received | `0x000220de`; 9: Linux |
| `+0x34` | bit 5 nothing received waits, 6 no room, 7 all is out, 8 busy | `0x04077baa`, `0x04078e78` |
| `+0x4c` | bits 3 to 5 the mode, 0 for plain SPI; bit 7 the LCD controller sends | `0x04078d52`, `0x0002213a` |
| `+0x54`, `+0x58` | how many words to send, bits 16 to 19 in the first; bit 15 of that: a command (0) or data | `0x0002206e`, `0x00022056` |
| `+0x5c`, `+0x60` | how many to receive | `0x00022098` |
| `+0x64` | bit 0 starts receiving, bit 1 sending | `0x000220d0` |

In the panel's modes only as many words go out as were asked for, and in plain mode each as it comes
(inferred: `0x04078ee0` sets the count and starts first, `0x04078176` doesn't). For the LCD
controller's pictures the count is in bytes, though a word has 16 bits (observed: `0xa000` for 128 x 160).
A transfer takes no time in the emulator, so the divider, the levels of the FIFOs and the gap between
words do nothing: [`registers/spi.csv`](../registers/spi.csv). Line 26 would be its interrupt,
by the name at `0x0002a1b0`; nothing registers it.

**The LCD controller.** The names are fpdoom's (`lcdc_base_t` in its
[syscode.h](https://github.com/ilyakurdyukov/fpdoom/blob/main/fpdoom/syscode.h)), the rest is from the driver
(`0x0402238c` to `0x04023198`), which one function calls for each refresh (`0x040209f0`):

| Register | |
|---|---|
| `+0x04` | size of the picture that is put together |
| `+0x08`, `+0x0c` | the part of it that goes to the panel; always all of it (`0x040216a8` insists) |
| `+0x10` | the colour behind the layers |
| `+0x20` | the image layer: control, address, address of U and V, size, length of a line, place |
| `+0x50`, `+0x80`, `+0xb0` | the OSD layers: the same, with the strength at `+0x18`, a colour at `+0x1c` for a layer that has only strengths, and the clear colour at `+0x20` |
| `+0xe0` to `+0xf0` | a part of the picture to memory: control, address, place, size, length of a line |
| `+0x100` to `+0x10c` | YUV to RGB: a mode, contrast, saturation, brightness. Always 1, 0x40, 0x40 and 0 (`0x040214cc`), so 0x40 is taken to be 1 |

Addresses are in words. A layer's control word: bit 0 on, bit 1 the clear colour on, bits 2 and 3 whose
strength counts, that of each dot (0) or of the layer (1), bits 4 to 7 the format, bits 8 and 9 the order of
the bytes, bits 10 to 12 how it is turned, 13 and 14 the order of U and V, bit 16 colours multiplied
already. The formats are 0 to 2 for YUV 4:2:2, 4:2:0 and 4:0:0, 3 RGB888, 4 RGB666, 5 RGB565, 6 RGB555 and
7 strengths alone (from how `0x04001068` and `0x040209f0` treat them; the names of 0 to 2, 4 and 6 are inferred).
The controller takes the top byte of a word first, and order 1 turns the bytes around, 2 the halves: the
driver sets 1 for YUV, 2 for 16 bits and 0 for 32 bits, as the picture block's does (inferred).

A picture to memory is how T_LCD puts up to eight layers together (`0x0407e5fc`), which it otherwise does with the
CPU (`0x0407e248`). That gave a check of the model: with the same layers from memory, the two functions of the firmware gave the
same picture in 16 bits, but for steps of one in the last bit of a colour (observed: three runs of 32 x 24 dots, with
RGB565, a clear colour, strengths of dots and of a layer, and multiplied colours, whose top byte says
how much of what is below shows). The scenarios don't get there: they only show RGB565 layers without strengths.

Not checked against anything, as the firmware's code for the CPU can't draw them: YUV and layers of strengths. YUV comes
from the camera's code (`0x0800f8c4`), and this phone has none. Which of U and V comes first and the formula, JPEG's, are inferred. Not modelled, and noted
in `lcd.log`: turned layers, RGB666 and bit 15 of the control words. The strengths of a 16-bit layer's dots
(`0x20d00058`) are never used ([`registers/lcd.csv`](../registers/lcd.csv)).

LCDC raw interrupt (`+0x11c`) bit 0 = refresh done, bit 1 = the panel's
tearing-effect signal: before each refresh the driver polls bit 1 for up
to 2 s (kern `0x40220ec`), so the emulator always reports it.

### JPEG decoder (`0x20200000` / `0x20210000`)

One block decodes JPEGs, makes them, and converts pictures: colours, a part of
the picture, size. Interrupt line 38 (`0x040677e4`) is for all of it. All of this
is **inferred** from the driver's code unless it says otherwise.

**The decoder.** The firmware reads the headers itself (`0x081064ca`) and gives the
block the tables, the kind of sampling and the coded picture (`0x080fe908`):

| Register | |
|---|---|
| `0x20200000` | bit 4 opens the tables, bit 7 says that they are open, bit 1 selects the converter |
| `0x2020000c` | size of the picture that is written, in whole MCUs: width from bit 0, height from bit 16 |
| `0x20200020`, `24`, `28` | interrupts: raw, enabled, write 1 to clear |
| `0x20200040`, `44` | first pair of buffers, for Y and CbCr; `48`, `4c` the second |
| `0x20200050`, `54` | the two buffers of the coded picture |
| `0x20200300` | quantisation, luma and then chroma: 32 words of two entries, entry i for the coefficient whose number has the 6 bits of i in reverse (`0x08105ac0`) |
| `0x20202000` | 162 words of Huffman symbols: AC luma in bits 0 to 7, AC chroma, DC luma, DC chroma (`0x0828da08`, `0x0828da46`) |
| `0x20210000` | bit 12: make a JPEG rather than decode one (`0x0407f8fc`) |
| `0x20210004` | MCUs in a row from bit 0, rows of them from bit 12, kind of sampling from bit 24 (`0x08105f36` has the numbers) |
| `0x20210400` | words in a buffer of the coded picture; bit 31 goes on with the first, bit 30 with the second (`0x080fe814`) |
| `0x20210404` | bit 31 forgets the coded picture; reads how many words were taken from the buffer |
| `0x20210408` | bit 0 skips as many bits as bits 24 and up say (`0x0827ed54`) |
| `0x20210418` | bit 31: ready; what it holds of the buffer already, below |
| `0x20210800` | bit 0 decodes as many MCUs as `0x2021087c` says; bit 30 reads 1 after an error |
| `0x20210870`, `74`, `78` | the DC predictors, given before a slice and read after it (`0x080fea16`) |
| `0x20210880` | MCUs between restarts, `0x3ffff` for none |
| `0x20210884`, `88` | which code lengths there are, DC and AC: length 1 in bit 15, luma in the high half (`0x0828d93a`) |
| `0x2021088c`, `cc` | the last DC code of each length, luma and chroma, 16 words each (`0x0828d8e4`) |
| `0x2021090c`, `4c` | the same for AC from bit 8 on, with the place of the symbols in bits 0 to 7 (`0x0828d90a`) |
| `0x20211800` | bits 12 and 13: halve the picture so often |
| `0x20211808` | the MCU that is next: column from bit 0, row from bit 16 |
| `0x2021180c` | how many MCUs go into a buffer |
| `0x20211810` | bits 0 and 1: the pairs of buffers that may be filled; bit 2 reads 1 when the picture is done |
| `0x20211818` | bit 0: write the picture |

The codes of a length follow those of the shorter ones as in any JPEG, so the last
code of each length gives the whole table (`0x0828dae4`). The symbols of the AC
codes are in the order of the codes. Those of the DC codes have a place for each
length: length n has room for 2^n of them, but no more than 12, behind the shorter
ones (`0x0828da08`).

The decoder gives one pair of Cb and Cr for two dots of a line, whatever the picture
has: for each line when an MCU has one row of blocks of Y, else for every second one
(`0x08261894`). So 4:4:4 and 4:1:1 become 4:2:2. Grey pictures have no CbCr.

The driver works in two ways. One waits in a loop for each band
(`0x080fea56`), with interrupts off. The other (`0x0827ed94`, T_JPEG) gets
interrupt 9 for a full buffer, 7 when the coded picture in a buffer is used up, so
that it fills the other one, and 12 and 13 for the end of its work, of which only
13 makes `0x04079e04` fail: the model has it for errors. When a picture doesn't fit its memory, it decodes slices
of it: after each it reads the predictors and works out from `0x20210404` and
`0x20210418` at which bit of the file the next one starts (`0x0827ef30`). It can't
tell the decoder how far it is in an interval of restarts, so the decoder has to
go by the markers there.

**The converter** (`0x04059800`, settings in `0x0405a394`):

| Register | |
|---|---|
| `0x20200008` | output in bits 0 and 1: 4:2:2, 4:2:0, RGB565, 32 bits; dithering in bit 2; input in bits 4 to 6: 4:2:2, 4:2:0, Y only, three planes, 32 bits, RGB565 |
| `0x2020000c`, `10` | size of the input and of the output |
| `0x20200040`, `44`, `48` | the planes of the input; `50`, `54` those of the output |
| `0x20200064` | the order of the bytes, of the input in bits 0 and 1 and of the output in bits 2 and 3; the driver sets 2 for RGB565, 0 for 32 bits, else 1 |
| `0x20200130` | bit 0 starts it, bit 1 without scaling, bit 2 for a slice, bit 3 takes a part of the picture, bits 4 to 6 halve it first |
| `0x20200134`, `138` | where that part starts, and its size |
| `0x2020013c` | the lines of a slice; from bit 16 on, how many lines it wrote since its reset |
| `0x20200200`, `300` | coefficients of the scaler, which the model doesn't use |

Interrupt 4 says that it is done. Slices of the input come one after the other, and
the lines made of each go to the start of the output, from where the driver moves
them (`0x080128b0`). It starts the next slice without a reset (`0x0801042a`), so the
reset with bits 1 and 2 of `0x20501040` begins a new picture. The reset also has
to clear bit 2 of `0x20200130`, as the driver never does.

`0x04059800` copies the first 0x200 bytes of the block to `0x04368890`, where nothing
reads them: that is why the runs touch registers that the driver has no use for.
`registers/jpeg.csv` has those.

**The model** takes the coded picture apart with the tables of the registers, puts
the same coefficients into a JPEG of its own and has Pillow decode that. Pictures
of our own went through the firmware's driver (`0x080cc3b4`) and came out right
(**observed**): 4:2:0, 4:2:2, 4:4:4 and grey ones, tables made for the picture, restarts, coded pictures of several
buffers, scaled ones, slices, and parts of a picture.

What it leaves out, or has from no evidence:

- Making a JPEG (bit 12 of `0x20210000`) isn't modelled.
- The dithering of RGB565 and the filter of the scaler: the model uses none and a
  bilinear one, so single dots differ from the phone's. It smooths CbCr a little,
  too, as Pillow does.
- How many lines each slice gives. The model gives those that it has everything for.
- Which of the three predictors is for Y, Cb and Cr. The driver hands them on
  without a look.
- What the decoder does with a picture that ends too early. The model says error.

### DMA controller (`0x20100000`)

`dma.py` models it, and its docstring has the registers. The layout is that of
Linux's sprd-dma driver, as far as the firmware's (`0x0001d4c8` to `0x0001dbb6`) shows
the same. Channel n, from 1 to 27, has its registers at `0x20100fc0 + 0x40 * n`
(`0x0001d62c`).

A channel moves data when a device's **request line** asks. Which channel a line
starts is its word at `0x20102000 + 4 * line`: the channel's number, or 0. Each driver
takes the first free channel and writes its number there. All that do (inferred from
their code; the search covered all programs, and only the main one has the
controller's addresses):

| Line | Device | Tied by | A request moves | In the runs |
|---|---|---|---|---|
| 0, 1 | UART 0: sending, receiving | `0x00020384` for the log; nothing ties the receiving side | what fits in the FIFO (`0x000205e4`) | |
| 2, 3 | UART 1, the same | the same | the same | |
| 4, 5 | PCM port: to `0x8f000000`, from `0x8f000002` | `0x040656ac` | 32 bytes first, then as many as its FIFO's levels say | |
| 6, 7 | SIM: to `0x89000000`, from `0x89000004` | `0x04007830` | the next 16 bytes at most to send; 1 byte to receive | tied to channels 3 and 4, never started |
| 8, 9 | codec: recording from `0x82003008`, `0x8200300c` (`0x04079556`) | `0x040791de` | 320 bytes | tied to channels 8 and 7, never started |
| 10, 11 | codec: playing to `0x82003000`, `0x82003004` | `0x040791de` | 320 bytes | channels 6 and 5 play every sound |
| 12 to 17 | USB: endpoints 0 to 5 as the driver counts them; it uses 2 and 4 to send, 3 and 5 to receive | `0x04007b74` | 32 or 64 bytes | |
| 18, 19 | SPI0: sending, receiving | `0x04077f50` | 16 words | |
| 20, 21 | SPI1, the panel's bus, the same | `0x04077f50` | the same | tied to channels 1 and 2, never started |
| 26 | image rotator | `0x00022b0a` | a list, see below | |

The columns "Line" to "A request moves" are inferred, the last is observed in the five
scenarios. The case `dma` of `tools/drivers.py` has the firmware's own code start UART 1's,
SPI1's and the USB's sending and turn a picture, `sim-dma` both of the SIM's, and
`usb-disk` endpoints 1 and 2 of the USB, and `uart` has the diagnostic port send its
answers by line 2. All end as the drivers want it (observed in the emulator).

What the code shows of the hardware (inferred, unless noted):

- **Two kinds of channel.** 1 to 18 have eight registers, 19 to 27 have sixteen and other
  fields in `+0x18` (`0x0001d62c`, `0x0001d6aa`, `0x0001d98a`). Only the rotator takes one of the second kind.
- **The count is live.** `+0x1c` has the bytes that are left while a channel runs: the SIM's
  driver asks how much came (`0x0400795a`, `0x0001db8c`).
- **Interrupts show while they are off**: the SPI's driver turns all four off and then waits
  for bit 10 of `+0x0c` (`0x0407861e`). So bits 8 to 11 are the raw state and 16 to 19 the masked
  one, which no code reads. `0x20100010` has to be the masked one: the handler raises an assertion for a
  channel without a callback (`0x0001d4c8`), as the SPI's are then.
- **Bytes can change places** on the way (bits 26 and 27 of `+0x18`): the USB's and the SPI's
  drivers turn the four bytes of a word around, or the two of a halfword.
- **Nothing copies memory to memory.** All callers tie a line, and no code writes a 1 to
  `+0x04`, which starts a transfer by software in Linux's driver. The model can do it.
- **One list.** `0x00022b0a` gives a channel the address `0x98000420`, in the rotator's own
  registers, for a list of transfers, and bit 3 of `+0x0c` interrupts at its end ("Image
  rotator"). No code writes such a list, so its form in the model, `+0x10` to `+0x3c` of a channel in
  that order, with bit 19 of `+0x18` for the last, is Linux's and not shown by the firmware.

The model's devices hold their line up or down with `Dma.request`. The codec's DACs do, by who owns
them and bits 13 and 14 of `0x82003018`, the SIM, for each byte that came and when it has none left to send,
the USB, while a FIFO has room for 32 bytes or holds a packet, and a UART, when bit 15 of its `+0x1c` is set
and all before is sent. SPI0 takes what it is sent at once.
SPI1 asks while bit 6 of `0x69000010` is set: for words to send always, and to have some taken when it received them. Nothing holds up
the lines of the PCM port, recording, and what SPI0
receives: such a channel waits, and `unmodelled.log` has a line for it. Not modelled: which
channel goes first (bits 16 and 17 of `+0x08`); the addresses where a transfer wraps around
(`+0x28`, `+0x2c`), whose switch in `+0x18` the driver never sets; the steps after a fragment or a block
(`+0x34` to `+0x3c`), which no caller uses; and how long a transfer takes.

### Image rotator (`0x98000400`)

Turns a picture that lies in memory by a quarter or half, or mirrors it. `rotator.py`
models it. It has no interrupt: a DMA channel moves the dots, and the end of its list
is the end of the picture. The registers are **inferred** from the code that writes them;
that the firmware writes them, in this order, is observed when a wallpaper is rotated.

| Register | Bits | | Written by |
|---|---|---|---|
| `0x98000400` | all | address of the source | `0x00022b72` |
| `0x98000404` | all | address of the target | `0x00022b7c` |
| `0x98000408` | 0-11 | height of the part to turn, in dots | `0x00022b86` |
| | 12-23 | its width | `0x00022b86` |
| | 24, 25 | bytes of a dot: 0 one, 1 two, 2 four | `0x00022bdc` |
| `0x9800040c` | 0 | the picture is the colour of a 4:2:2 one, see below | `0x00022c06` |
| | 1, 2 | angle: 0 is 90 degrees clockwise, 1 is 270, 2 is 180, 3 mirrors | `0x00022bf2` |
| | 3 | starts | `0x00022c1a` |
| `0x98000410` | all | dots in a line of the whole source | `0x00022bae` |
| `0x98000414` | 0-11, 12-23 | x and y of the part to turn; the firmware always writes 0 | `0x00022bae` |
| `0x98000420` on | | the transfers, for the channel to read | nothing |

- **Source and target**: `0x080848ee` cleans the cache for the first address before the start
  and empties it for the second at the end (`0x08084a42`).
- **Bytes of a dot**: `0x08084a66` has 0 for the Y of 4:2:2 and 4:2:0 and for grey, 1 for RGB565 and 2 for the two formats
  of four bytes. The plane of colour goes as a second picture, with pairs of Cb and Cr
  as dots of two bytes (`0x08084ae4`).
- **Angle**: `0x080ba1b2` has the same numbers in degrees, and `0x040236e0` turns a layer dot by dot where
  `0x04023370` would use the block, with the first line of the source going down at the right for
  what is 0 here. The menu calls 0 "Rotate right" and 1 "Rotate left" (observed). The fourth is
  neither of them, and `0x08264c8c` doesn't swap width and height for it; that it swaps left and
  right, and not top and bottom, is a guess. The menu doesn't offer it.
- **4:2:2**: a quarter turn makes two columns of dots that share a colour into two lines that share
  it, so the block has to thin the colour out one way and double it the other. For that alone
  `0x08084ae4` sets bit 0, and halves the height. The model leaves every second line out; whether the
  phone does or takes the mean isn't known. Only a camera or a layer of that kind would need it.
- **Its order**: `0x00022b0a` turns the clock on, bit 15 of `0x20501080`, resets the block with bit 12
  of `0x20501040`, and sets a channel up for request line 26 with the list at `0x98000420`. `0x00022ad4`
  sets the function for the list's end, `0x080848b8` writes the registers and starts, and
  `0x08084874` waits up to 5 s. All of it again for the colour. No code clears the start bit,
  and the next picture writes `0x9800040c` twice before it starts, so the reset has to clear it.

How the block divides a picture into transfers isn't shown by any code. The model gives one for
each line of the target, all at `0x98000420` and all for one request; the picture is the same however it is done. The list
of registers that a crash dump has (`0x0002ca78`) ends at `0x9800043c`, 8 words after that address, while the model
gives the 12 words that a channel has. So the phone's transfers may be shorter; no code can tell.
How long the phone takes isn't known either: here it is one block.

### Sound

The MMI synthesises ringtones on the ARM (thread `T_MIDI`, 22050 Hz) into a
FIFO; a mixer (user `0x822bf20`) and the kernel's audio HAL (descriptor
`AUDIO_HAL` at RAM `0x4390f80`) turn that into stereo at the rate of the DAC in a ring
buffer, and the DMA channels 6 and 5 copy blocks of 160 samples from the ring to the
voice-band codec's DAC FIFOs at `0x82003000` and `0x82003004`. "DMA controller" has the
channels.

**The DAC's rate** is the low 4 bits of `0x8a00200c`, in the analogue control block and not
in the codec: `0x000224c8` writes there what `0x00022434` finds for a rate (observed).
0 to 10 stand for 96,000, 48,000, 44,100, 32,000, 24,000, 22,050, 16,000, 12,000, 11,025,
9,600 and 8,000 samples a second. Each sound brings its own: the alarm and the ringtones
play at 32 kHz, keypad tones at 22.05 kHz (observed). That 3 is 32 kHz agrees with what was
measured before: at that rate Nokia Tune is in tune. Until the firmware writes a rate the
emulator takes 32 kHz; only silence plays then. `0x00022416` sets the rate for
recording, in steps of 4,000, in `0x8a002018`.

**The codec's registers**, at `0x82003000`:

| Register | |
|---|---|
| `+0x00`, `+0x04` | FIFOs of DAC 0 and DAC 1 |
| `+0x08`, `+0x0c` | the same for recording |
| `+0x10` | samples per request to the DMA, less one: bits 8 to 15 for playing, 0 to 7 for recording (`0x0407f452`) |
| `+0x18` | bit 15 the codec is on; bits 13 and 14 DAC 0 and DAC 1 ask the DMA, 11 and 12 the same for recording; bits 9 and 10 let the ARM fill the FIFOs by hand (`0x0407f4a8`) |
| `+0x3c`, `+0x40` | where the sound comes from: bit 0 of the first is the radio (`0x040177f6`); 2 bits a DAC in the second (`0x0407f5dc`), 0 for the FIFOs and 1 for the radio |
| `+0x44` | digital gain: 7 bits and a switch for DAC 0 in the low byte, for DAC 1 in the next (`0x0403d450`, `0x0403d3fc`) |
| `+0x48` | bit 10 the filters are on, 9 clears what they remember, 11 the level control is on; bits 0 to 8 a setting of unknown meaning (`0x0403d34c`, `0x0403d368`) |
| `+0x4c` to `+0x74` | the 11 numbers of the level control (`0x0403d3ac`) |
| `+0x78`, `+0x7c` | side tone, what the microphone hears: gain in bits 4 to 10, bit 12 its switch |
| `+0x80` | bits 4 and 5 loop the recording side (`0x0407f614`) |
| `+0x88` | bit 8 the vibration (below) |
| `+0x8c` to `+0xac` | its tone |
| `+0x100` to `+0x1a8` | the filters |

The settings from `+0x44` on come from the audio mode, a record in the phone's NV memory for
each way the sound can come out, and are written anew for each sound (observed), by
`0x08234f90` and what it calls. So what the codec's reset undoes (bit 18 of `0x8b001068`,
at the end of each sound) doesn't matter: a run with 76 resets read nothing between a
reset and the next sound but to change some of its bits, and wrote every one of them again
before that sound; the vibration's are written when it is used.

**The filters** are six stages of 0x1c bytes, each a gain and a biquad, and a gain after the
last. In a gain 0x1000 is 1, in a biquad 0x4000: that is what the design writes for a
filter that does nothing (`0x080ef574`). For the samples *x* and the results *y*

    y[n] = (r4 x[n] + rc x[n-1] + r14 x[n-2] + r10 y[n-1] + r18 y[n-2]) / r8

with the registers named by their place after the stage's gain. Observed: what is
written where. Inferred, from the code: the order, as each gain is designed with the biquad
after it (it is doubled when the numbers of that are halved to fit in 16 bits); the signs, as
`0x080caf60` turns those of the last two, and all filters of the runs are stable with them and
some aren't without. For a change of settings the firmware brings the gains down to 0 in
ten steps of 1 ms, writes the numbers with bit 9 of `+0x48` set, and brings the gains up again.
With the filters off, sound still plays though all seven gains are 0, so they don't count
then (`0x08234f90`).

**The digital gain** goes from 0 to 0x78. How loud a step is, the firmware doesn't say outright. The
emulator takes +18 dB at 0 and 0.75 dB less for each step (inferred): the gains of the filters'
bands go from -72.0 to +18.0 dB (`0x080ef574`), which is 120 such steps, and Linux's driver for
this codec, which is under the GPL, starts with 0x18, which would be 0 dB.

**The vibration.** No control of a motor was found. For the vibration the phone plays a sound of
type 15 (`0x0818f272`) and has the codec add a low tone of its own (bit 8 of `+0x88`; observed), which
is for the loudspeaker to shake the phone (inferred). The first four numbers are -sin and cos of the tone's
step per sample, 32 bits each in two registers, the upper half first: the firmware has 175 Hz for
44.1 kHz and 180 Hz for 48 kHz (`0x0407f7f0`); the two squares add up to 1 within 1 in 10^9. At
32 kHz the audio mode has its own (`0x081e94b2`). The other five are of unknown use, perhaps the
strength. The emulator writes "vibration on" and "vibration off" to its log, and
doesn't play the tone. The alarm vibrates a second in two (observed).

**Left out**, as nothing in the firmware says what the numbers do: the level control, bits 0 to
8 of `+0x48`, and how the hardware rounds. Those registers read back what was
written, and [registers/audio.csv](../registers/audio.csv) has the proof.

Bits 5 and 6 of `0x8b0001c4` give DAC 0 and DAC 1 to the ARM (`0x0407f344`) and
bits 9 and 10 have the codec play the ARM's side (`0x0002083c`); otherwise they are the DSP's. In the runs all
four are set whenever the DMA feeds the FIFOs (observed). The model takes nothing for a
FIFO that isn't the ARM's or, from the DMA, doesn't ask for samples, and is silent while the codec is off or plays
the DSP's side. Which bit is whose follows from `0x0407f648`, which gives the same two sides their
FIFOs. That `0x82003000` is the left one is inferred.

**In a call** the DSP has the codec (observed, over the made-up network). The driver sets up both sides as for the ARM, with bits 3 to 6 and 8 to 10 of
`0x8b0001c4`, and leaves `+0x18` at 0, so the DMA does nothing. Then it clears bit 2, by `0x0407f7b2`, and sets it again when the call is
over. From one to the other `audio.py` takes sound from the DSP. The rates are 8,000 a second for the DACs, code 10 in
`0x8a00200c`, and for recording, 2 in `0x8a002018`.

- **The microphone**: its supply and its gain, step 6 in bits 6 to 8 of `0x82001398`, in the PMIC, then the converters of the recording side, bits 1 and 3 of
  `0x8a002000`. While they are off the DSP gets silence in the emulator. The loop from there to the loudspeaker, the side tone, is off.
- **What is heard** goes through both DACs to the loudspeaker's output, bits 0 and 13 of `0x8200139c`, and not to the earpiece's, which stays
  muted. "Loudspeaker" in the call's menu raises the gain in bits 12 and 13 of `0x820013a4` from 1 to 2 and gives the DSP two pieces of settings.
  So this phone has one speaker for both (inferred).

Between the codec and the amplifiers the DACs have a switch each: bits 0 and 2 of `0x8a002000`, and bits 1
and 3 for recording (`0x000223c0`, `0x000223dc`). A DAC that is off plays silence in the emulator; in the
runs both are on for every sound (observed). Four more registers of that block get
the same numbers each time and are plain storage ([`registers/audio.csv`](../registers/audio.csv)).

The power-up also waits on an analogue control block at `0x8a002000`
(IRQ 16): after starting a ramp through bit 14 of `+0x0c`, the state
machine enables the block's interrupts (`+0x28` bits 0-1) and arms a
600 ms timer; status `+0x20` bit 5 ends the wait early (its deferred
handler, kern `0x4066ffc`, runs the timer's callback). The emulator raises
it 20 ms after it is enabled; without it every sound starts 600 ms late.

Before any of this runs, an audio power state machine (kern `0x40670fa`,
handler table at `0x40a59d8`) powers the codec up. Its calibration step
(kern `0x402b476`) writes `0x6006` then `0xe006` to the codec register
`0x820013d4` and waits for bits 12 and 10; without them the ARM data path
(bit 12 of the HAL flags) is never enabled and the DMA plays its silence
buffer (`0x4390d00`). A later step (kern `0x402b538`), first needed by the
alarm tone, sets bits 8, 5 and 7 of the same register and polls for bits 4
and 3 with no timeout; without them `SPRD_CODEC_TASK` spins forever and,
being of higher priority, starves the MMI. The mixer drops the samples when the active profile
mutes ringtones (Silent). Keypad tones take the same path.

What the DACs play is heard only through an amplifier that is on (bits of
`0x8200139c`) and mixed in (bits of `0x820013a0`): `audio.py` has them for the
loudspeaker, the headphones and the earpiece, and plays silence without one.
The gains in `0x820013a4` have 4 steps for the loudspeaker and 16 for the
others. How loud a step is, the firmware doesn't say, so the emulator leaves
them out, but for the earpiece's 15, which mutes it (kern `0x402b8dc`).

### FM tuner (`0x88002000`, `0x8d000000`)

`tuner.py` models the receiver as its driver (`0x0401731c` to `0x04019364`) uses it, with four made-up
stations. What the driver writes and reads is **observed** with the radio application; what it means is
**inferred** from the code, and for the status registers from the labels that the engineering menu
("Fm Observe State") puts beside them (`0x0803cc60`).

| Register | Bits | | |
|---|---|---|---|
| `0x88002000` | 13 | set and cleared again before the block is set up: its reset | `0x040177f6` |
| | 19 | searches upwards | `0x04017a4a` |
| | 22 | set while the status registers are read and while it tunes; not modelled | `0x040179be`, `0x040178d6` |
| | 27-31 | which samples a test records; not modelled | `0x04017bd4` |
| `0x88002004` | 31 | runs: what the mode says, then it plays | `0x04017888` |
| `0x8800200c` | 0-16 | the frequency in kHz, or where a search starts | `0x040178d6` |
| | 20-28 | how far off the receiver mixes the station, in kHz with a sign; not modelled | `0x040178d6` |
| `0x88002018` | all | mode: 2 tunes, 1 searches | `0x040178d6`, `0x04017a4a` |
| `0x8800201c` | 0-16 | lower end of the band, 87,500 kHz | `0x04017c86` |
| `0x88002020` | 0-16, 24-31 | upper end, 108,000 kHz, and the step, 100 kHz | `0x04017c86` |
| `0x88002030`, `+0x34`, `+0x38` | 0 | interrupt when done: on, clear, status | `0x04017540` |
| `0x880020ac` | all | "Seek Cnt": how many channels a search looked at | `0x04018216` |
| `0x880020b0` | 16 | no station there | `0x04017540` |
| | 0-7 | "Rssi" | `0x0401827e` |
| `0x880020b8` | all | "Freq Seek": the frequency, in kHz | `0x0401821c` |
| `0x880020bc` | all | "Freq Offset": how far off the station is | `0x0401822a` |
| `0x880020c0` | 0-8 | "Rf Rssi": the input's power in dBm, with a sign | `0x04018230` |
| `0x88002170` | 21 | silence | `0x04017e90` |
| `0x880020cc` to `0x880020e0`, `0x8800212c` to `0x88002134` | | calibration, see below | `0x04019312` |

[registers/fm.csv](../registers/fm.csv) has the settings that need no model: 70 registers, most of them from
one table (`0x042fb938`). All but a few always get the same numbers.

- **The analogue part** has one word for all its registers, `0x8d000000`: the register's number in bits 16 to
  30 and 16 bits to write (`0x040174cc`), or bit 31 instead, and then a read gives that register
  (`0x040174e6`).
- **The interrupt** is IRQ 44, a plain one: no FIQ and no other thread has a part in it. `0x040175f8` registers
  the handler `0x04017540` and turns the line on when the radio is opened, `0x04017d5e` takes both back. The
  handler notes at `0x042fb908` that the tuner is done and whether it found a station, and the thread that
  asked waits for that in a loop without an end (`0x040178a4`).
- **Tuning** (`0x040178d6`) goes to a frequency; **searching** (`0x04017a4a`) starts one channel after the one noted last
  and lets the tuner go on by itself. Both ways to look for all stations (`0x04017aca`, `0x081d604e`) end when a
  search comes out lower than it started, so at the end of the band the tuner has to go on at the other
  end (inferred). That a search without a station ends after one round is the model's choice.
- **How good a station is.** For one that a search across 104 MHz found, `0x04018064` wants more than 0x1b0, which is -80 dBm,
  and an offset under 2,400. The model takes the -80 dBm for all of them.
- **The antenna.** The application opens without a headset too, but asks for one "to get better performance"
  (observed). The model takes 30 dB off without it, which leaves one station of four.
- **Clocks.** `0x04017e90` moves the CPU or mixes the station from its other side where a harmonic of the phone's
  own clocks would fall on it, at 89.7, 93.0 and 102.5 MHz among others.

**Calibration.** `0x04019312` runs at every start, before the first task. It measures three things, each until a bit says that it is
done, without a limit:

1. A setting of the analogue register 0x1e, by halves, at which the low byte of `0x880020d0` is 8 less than in a first measurement
   with another number in bits 8 to 15 of `0x88002130` (`0x04018618`): perhaps a filter's width. Bits 0, 4 and 5 of
   `0x88002134` start it and bit 28 of `0x880020e0` ends it.
2. For five gains, the settings of both paths in the analogue register 0x10 at which the two counts of `0x880020e0`
   pass 0x800 (`0x04018894`, `0x04018b0e`). Bits 0 and 8 start it and bit 24 ends it. Of two measurements the
   search keeps the further one, unless they are as far off as each other (`0x04018842`). Tried in the emulator: with counts that
   follow the setting smoothly it ends far from the right one, with counts that jump from one extreme to the
   other it finds it. So the block probably counts the output of a comparator.
3. The difference of the two paths, from four numbers in `0x880020d8` and `0x880020dc` for a tone of the tuner's own at 83.2 MHz
   (`0x040191d6`, `0x0401903a`). Bit 31 of `0x8800212c` starts it and bit 16 of `0x880020cc` ends it.

The model's answers are made up so that the searches find something; what they find only goes to
the analogue part and the filter. Its reset with bit 23 of `0x8b000068` (`0x040175f8`) can't undo the analogue
registers, as nothing sets those from the calibration again (inferred).

**Sound.** The tuner feeds the codec itself: bit 0 of `0x8200303c` connects it (`0x040177f6`) and `0x82003040` has both DACs take it
instead of their FIFOs (`0x0407f5dc`), so no DMA runs while the radio plays (observed). The codec's gain and filters and the
amplifiers are the same as for any sound. In the emulator each station plays a tone of its own.

**Not known:** how long the tuner takes (the model: 4 ms for each channel that a search goes on to), what `0x880020a4` ("Agc sts"), `0x880020c4`,
`0x880020c8` and `0x880020d4` ("Pwr30", "Pwr31") hold, which bit of `0x880020b0` is the "Pilot", and bit 16 of `0x88002000`,
which only the calibration tool's functions read (`0x00022e54`): all of these read 0.

### Flash and saved state

[FLASH.md](FLASH.md) maps every byte of the flash, and the areas below.

The controller (`0x20a00000`) can have two chips: `+0x20` chooses the one that
gets the commands (`0x040c4d9a` writes the one whose ID it reads), and the first boot stage's driver has registers
for the second from `+0x80` on (`boot1:0x40004860`). The phone has one; the firmware never asks
for another (observed), which would get no answer in the emulator. Bit 0 of `+0x00` changes between commands and
reading as memory, `+0x1c` is a timing and `+0x200` the size in MB: plain storage
([`registers/flash.csv`](../registers/flash.csv)).

The firmware keeps its settings, contacts and messages in the running NV area
of the flash, flash `0x398000` to its end (observed: the range the code at
flash `0x13818` takes from the record at flash `0x107c4`, and a run changes
sectors from its first on). It writes them through the SPI flash
controller, as soon as a setting changes (a burst of programs and erases
within a few milliseconds). The flash model applies those writes to its
in-memory image; `--state FILE` saves that image 2 s after the firmware
last wrote it, and again at the end of a run, and boots from it next time,
with `FILE.source` holding the SHA-256 of the dump it came from.

**How an item is stored.** An item has a number from 1 to 0x1599 (`0x04032f32`)
and, through the cache, up to 0x4fff bytes. A record is a header of four halfwords
and the data, padded to a halfword: the number, or 0 once it is deleted, a
checksum, the number again, and the size. The checksum is 0xc50f and the low 16
bits of the second number's address, plus all halfwords from there to the
record's end (`0x040c3422`): a record that moves gets another one. The size is
written first, then the data, the numbers and the checksum (`0x04032e06`), so a
record that was cut off doesn't count. A sector ends with three halfwords: at -6
the mark of a cleaning, which only the spare sector has, at -4 how often the
sector was erased, at -2 0x55aa.

A change adds a record and then deletes the old one (`0x040339a2`). It goes to
the sector with room that was erased least often, then to the one with the least
waste, then to the fullest (`0x04032c74`). T_EFS begins a cleaning when the worst
sector has more than three quarters of waste, or no sector has 0x2000 bytes free
(`0x04033aae`), and does a step of it between requests (`0x04033bbc`): it erases
the spare sector, the first of the 13, and marks it with the number of the sector
and 0xff, copies there what counts, changes the 0xff to the number's complement,
erases the sector, copies everything back and clears the mark. The copy stays
until the next cleaning or start. Without room for a write it all happens at once
(`0x04033174`). A start goes by the mark (`0x040336b6`): with the complement the
copy is whole and moves back, with anything else it is erased, as the sector is
still there. Of two records of an item the later sector's counts
(`0x04033350`).

That leaves one weak spot. When an item is written while the sector with its old
record is being copied, only the copy is deleted, not the old record. If the power
goes off before the copy is whole, the old record is there again, and it counts if
its sector comes after the new one's.

All of this is observed. `tools/nv_items.py check` has `nvstore.py` do what the
runs ask of the storage, and the flash has the same bytes at every request and
every step of a cleaning. It also starts the phone from cleanings that were cut
off after each kind of step, and from the weak spot. Only the cleaning at once
(`0x04033174`) didn't run: inferred.

In front of it is a cache in RAM (`0x0400dd12`): a write goes there and wakes
T_EFS, which writes it to the flash. Items 1 to 4 and 6 to 8 are read from the fixed
NV in place (`0x0400d808`); the others are copied from there to the running
NV when they are missing or the fixed NV is a new one (`0x0400ddae`): item 0x177
has the number and the checksum of the one that was copied. When a read fails, as
of an item that is shorter than what is asked for, an item below 700 comes from
the fixed NV again, if that has it in this size (`0x0400d972`).

[FLASH.md](FLASH.md#saved-state) has the other areas and who owns which item.

### PSRAM controller (`0x20000000`)

Only the first boot stage uses it, and only in `0x00002eac` (inferred, from a search of all four
programs; a set-up for another kind of chip, `boot1:0x40008958`, is there too, but nothing calls it):

1. It writes settings with which any chip can be asked: `+0x00`, `+0x04`, `+0x20` to `+0x38`, `+0x50`,
   `+0x5c` and `+0x94`, then `+0x88` and `+0x8c`.
2. It clears bit 0 of `+0x84`. Now the first bytes of the PSRAM are the chip's mode registers, and it takes
   the maker from bits 0 to 4 of byte 1. It asks once more for bit 5 of byte 1 and bits 0 to 2 of byte 2, and
   leaves a note of all three in `0x20500168`, which nothing uses ([registers/clock.csv](../registers/clock.csv)).
3. `0x00002e70` looks the maker up in the table at `0x00004b40`, and the entry's numbers go to the same
   registers and to `+0x08` and `+0x54`; one more goes to the chip's mode register 0.
4. It sets bit 0 of `+0x84` again, and the PSRAM is memory.

| Maker | What the stage does (observed: `tools/boot.py`, the case in brackets) |
|---|---|
| 6 | writes 0x5a5a to `+0xa0` and sets bit 0 of `+0x80`, before it looks for the timings; they are the table's first entry (`maker-6`) |
| 0xd | the same, but clears bit 0 of `+0x80`; the second entry; at the end also changes mode registers 4 (its low 4 bits to 8) and 6 (sets bits 4 to 7) (`maker-13`) |
| any other | finds no entry and doesn't look whether it did: it takes the "timings" from address 0, which is the start of the flash, and goes on (normal run) |

So the phone must have a chip of 6 or of 0xd (inferred: with the third way a real memory would hardly work).
Which one isn't known: the stage treats both as possible, nothing else in the firmware asks, and the note is only
kept. That the settings of step 1 are those of 0xd in `+0x5c` and `+0x94` says nothing about this
phone, as they are written before the maker is known. AP Memory's public
[datasheet](https://www.apmemory.com/tw/downloadFiles/0324112221b2583847) for a chip of this kind has 0xd (01101) as
its own number in the same bits, and the size in those of byte 2; whose number 6 is wasn't found.

`psram.py` has bit 0 of `+0x84` and the mode registers. They are 0 at the start, so the emulated phone goes the third way,
which does no harm there, as its memory has no speed. With either maker it gets to the first task at the same block (observed).
The other registers are plain storage ([registers/psram.csv](../registers/psram.csv)).

### Battery and charger

The battery is ADC channel 2 (`0x62`, 690 mV + 1.25 mV per step with the
calibration below). The charge manager (thread `CHGMNG_SRV`, message switch
at flash `0x1baa6`) turns it into a level through one of three 12-point
tables (the code at flash `0x1b3da` picks one, and copies one of them at
`0x1b494`); about 3.6 V gives Battery low, 3.5 V Low battery, and 3.4 V
Battery empty and a power-off.

Plugging the charger in raises PMIC EIC input 0 (kernel input 7, callback
kern `0x40008e8`), but the handler (flash `0x1bdfe`) ignores the level and
reads the charger status `0x8200155c`: bit 2 = charger present (flash
`0x212ac`); without it the phone says the battery is not fully charged, as
when unplugged. While charging, a check every 500 ms (flash `0x1b760`):

- measures the charger voltage on ADC channel 3 (`0x63`) on the small
  scale, times 1000/74 (flash `0x1b58a`); four readings under 4300 mV in a
  row mean unplugged;
- ends the charge when status bit 4 (flash `0x212a2`) has been set for ten
  checks (reason 4: "Battery full. Unplug charger from socket.");
- stops on status bit 1 or 0 (flash `0x212b6`, `0x212c0`) as a fault
  (reason 5: "Not charging").

Bit 0 of `0x82001550` switches charging off (flash `0x210da`). Its bits 4 and 5
are the voltage at the end of a charge, 6 to 11 a trim; `0x82001554` has the
charging current from 300 mA on in steps of 50 mA in bits 10 to 14, the voltage
to charge again from in 6 to 9, and the one that is too much in 0 to 5;
`0x82001558` the current that ends a charge, as a share, in bits 2 and 3 (flash
`0x21120` to `0x2124e`). The emulated battery charges at `--charge-minutes`
whatever the current.

The small scale has to be calibrated, from the eFuse ("eFuse" below). The kernel
builds the ADC calibration (kern `0x4015728`, record at RAM `0x42fbf44`):
the battery scale from block 5 bits 28-21 and 20-13 (flash `0x1df08`; 0
gives the 1.25 mV per step above), the small scale from block 5 bits 12-5,
which must be at least 46, and block 6 bits 29-22 (flash `0x1df66`). With
the eFuse all zero the small scale stays uncalibrated, every charger
reading converts to 0 mV, and the charger is taken out within 2 s; the
emulator's eFuse puts 1000 mV at raw 3276 and 100 mV at raw 328.

Started by the charger (power key not held), the phone boots into
charging-only mode, with its first screen after 1.0 s (observed). If the USB
lines look like a computer's port ("USB lines"), the kernel (kern `0x40263cc`)
first waits up to 15 s for a PC there, cut short only by the charger going or
the power key.

### eFuse (`0x82002000`)

16 blocks of 32 bits. A read (`0x000215c6`, `0x00002844`, `bootrom:0x000025ba`): the block's number goes to
both halves of `+0x08`, bit 1 to `+0x0c`, and once bit 1 of `+0x14` is clear, which has 3 ms, the word is
at `+0x00` (observed). Burning is bit 0 of both, with the word in `+0x04`, a bit for the block in
`+0x10` that opens it (`0x0002137c`) and 0x8810 in `+0x20` (`0x00021610`; inferred: no run does it, and the emulator
only notes it). Bits 28, 29 and 31 of `+0x10` are the power, on for each read (`0x000214b0`).
The emulator has a word at once, and only when a read asks for one. Its words are made up;
all but blocks 5 and 6 are 0.

### GPIO and lights (`0x8a000000`)

76 pins in banks of 16, 0x80 apart (observed: `0x0001e7a8`). `gpio.py` models
all of a bank's registers but the input enable:

| Offset | What | Evidence |
|---|---|---|
| `+0x00` | data: the level of a pin, or what an output drives | observed: `0x0001e82a`, `0x0001e856` |
| `+0x04` | data mask: 0 takes a pin out of the data register | observed: `0x0001e8e6` writes it, and `0x00015eae` and `0x00015eee` raise an assertion when it is 0; what it does: Linux, fpdoom |
| `+0x08` | direction, 1 = output | observed: `0x0001e9e0`, `0x0001ea16` |
| `+0x0c` | the interrupt is for a level (1) or an edge (0) | inferred: `0x0001eaca`; Linux |
| `+0x10` | for both edges | inferred: `0x0001eaca`; Linux |
| `+0x14` | high level or rising edge (1), low or falling (0) | inferred: `0x0001eaca`, and `0x04000a8c`, which asks for the level that a pin doesn't have; Linux |
| `+0x18` | interrupt enable | observed: `0x0001e978` |
| `+0x1c` | raw status | Linux; the firmware never reads it |
| `+0x20`, `+0x24` | masked status, clear | observed: `0x0001ea5c`, `0x0001ea92` |
| `+0x28` | input enable | Linux; only the FM test writes it (`0x0401776c`) |

"Linux" is the public driver for later chips of the family,
[gpio-sprd.c](https://github.com/torvalds/linux/blob/master/drivers/gpio/gpio-sprd.c),
with the same offsets.

What the firmware does with the pins ("Pin mux" below has the list):

- `0x00016be0` goes through the table at `0x0002ac50` at the start. It makes GPIO
  0, 4, 24, 32 to 35, 52 and 53 outputs, all low but 52, and GPIO 3 an input
  (observed).
- Later only the torch, GPIO 0, and GPIO 4, high while the radio plays, change
  (observed). Up twice on the home screen toggles the torch, holding Up
  lights it while held, and the factory test menu (`#*8378#0#`, Item test) has a
  test of it.
- GPIO 3 is read once, by the panel's driver, which adds its level to the panel's
  number (`0x04060c9c`, observed). The emulator holds it low, which goes with the
  number it gives. Which level the phone has isn't known.
- The SPI's lines by hand (`0x04078d0a`), the FM test and the PC's GPIO test
  (`0x0800b972`) can use others. No run gets there.

**No pin ever interrupts, so line 10 never comes**, though `0x00015de8` turns it
on. A pin's enable bit is set by `0x0001e978` alone, called only by `0x00015cec`:
for a pin that has interrupted, for that of the chip with more inputs, which the
phone hasn't ("I2C" below), and for one that `0x0001619a` takes. Only
`0x04000a8c` calls that, for an input of the table at `0x04098b48` that is a pin.
But the five inputs it is called for (`0x04016a68`) are lines of the EICs. The table has
pins only for the torch, for GPIO 4 and for 52 and 53, which nothing here uses as
inputs. Observed: in the scenarios and the extra runs of `tools/coverage.py` no
pin's enable bit is ever set. Inferred: that there is no other way, from a search of
all programs for the calls, the block's address and the ways to make it. A PC can
write any register (`0x04003716`). The model interrupts all the same: the case
`gpio` of `tools/drivers.py` has the firmware take two pins, and its handler, its
deferred part and its debounce get their interrupts.

The factory menu's vibrator test switches the audio path and the codec's vibration on and
off once a second ("Sound").

### I2C (`0x86000000`, `0x86001000`)

**The phone doesn't use it.** The firmware has a driver with four buses, the table
at `0x0002d27c`: 0 and 1 are the two blocks, 2 and 3 two pins each, moved by hand.
`0x000219d8` opens a bus and has three callers:

- `0x04015fc4` and `0x0401600c`, for a chip with more inputs. The phone has none:
  `0x04037920` returns 0, and `0x04016050` then notes that there is none
  (observed), which every user of the chip checks (inferred).
- `0x0800b2be`, a test command for a PC, which reads one register of a device on
  bus 0. No run gets there.

Buses 2 and 3 can't work here: `0x04077320` looks up their pins as inputs 0x56 to
0x59, which the phone's table at `0x04098b48` doesn't have, and raises an assertion.
Observed: in the scenarios and the extra runs of `tools/coverage.py` nothing touches
the two blocks, and lines 13 and 14, theirs by name, stay off. Only their clocks are
switched on at the start (`0x0001ca82`, `0x0001cab8`). So the emulator has no
model of them.

### Pin mux (`0x8c000000`)

A word for each pin, with no device model: nothing the emulator does depends on
one. `registers/pinmux.csv` has the proof for each, with its name.

The table at `0x0002a8f8` has a value for all 104, `0x8c000004` to `0x8c0001bc`,
and `0x00016b5c` writes it early in the firmware's start. The code changes the
flash's six for a chip number or a PMIC bit that this phone hasn't (more drive), and
four for a chip of version 0 (`0x00010eda`); `0x040032f4` sets those four again for
the same other chip number.

| Bits | What | Evidence |
|---|---|---|
| 0, 1 | output, input while the chip sleeps | inferred: `0x0800b972` sets bit 0 for an output and bit 1 for an input; Linux |
| 2, 3 | pulled down, up while it sleeps | Linux |
| 4, 5 | function, 0 to 3 | observed for `0x0829a77c`: a GPIO is function 0 for 0 to 3 and function 3 for the others; `0x04078cc6` |
| 6, 7 | pulled down, up | inferred: `0x04080df0` pulls the card's lines up when the slot goes on, and down when it goes off; Linux |
| 10 | not known; the flash's six pins have it until the table is written | observed: `boot1:0x400065d4` and `0x040c4e20` set it |
| 11 | input with a Schmitt trigger | Linux |
| 12 | with bit 7, a stronger pull-up | Linux; the boot ROM (`bootrom:0x00002032`) sets both for two pins |
| 13 | the sleep settings follow the ARM's sleep | Linux |
| 19 to 21 | drive strength | Linux; `0x00016b5c` |

"Linux" is the public driver for later chips of the family,
[pinctrl-sprd.c](https://github.com/torvalds/linux/blob/master/drivers/pinctrl/sprd/pinctrl-sprd.c),
whose layout agrees with this firmware wherever its code shows a field (inferred:
that the rest agrees too). `0x8c000004` stands before the pins and has another
layout, which isn't known.

**Which pin is which.** A test command for a PC (`0x0800b972`) has a table at
`0x0829a77c` with the pin register of each of the 76 GPIOs, so those numbers are
the firmware's own (observed). What a pin is for comes from the driver that uses
it, or is a guess:

| GPIO | Registers | Use | From |
|---|---|---|---|
| 0 | `0x8c0001b0` | torch | driver (`0x040007b8`) |
| 3 | `0x8c0001b8` | which LCD panel is fitted | drivers (`0x04060c9c`) |
| 4, 5 | `0x8c0001ac`, `0x8c0001a8` | the port an assertion prints on, as function 0; GPIO 4 is also high while the radio plays (`0x04000cb8`) | `0x00010b10`; that it is a UART: guess |
| 6 to 10 | `0x8c000040` to `0x8c000050` | keypad, outputs | guess |
| 11 to 15 | `0x8c00002c` to `0x8c00003c` | keypad, inputs | guess |
| 21, 23, 24, 22 | `0x8c000100`, `+0x04`, `+0x0c`, `+0x08` | SPI0, plain pins in this phone; 21 is the FM antenna's in a test (`0x040182ca`) | driver (`0x0002d368`) |
| 27, 25, 26, 28 | `0x8c00013c`, `0x8c000138`, `0x8c000140`, `0x8c000144` | SPI1, the panel's bus | driver (`0x0002d368`) |
| 29, 30, 64 | `0x8c00014c`, `0x8c000150`, `0x8c000148` | LCD | guess |
| 32 to 35 | `0x8c000194`, `0x8c00019c` to `0x8c0001a4` | the FM tuner's data in a test; UARTs for the boot ROM | `0x0401776c`; UART: guess |
| 36 to 39, 56, 57 | `0x8c0000ac`, `0x8c00009c`, `0x8c0000b0`, `0x8c0000a8`, `0x8c0000a0`, `0x8c0000a4` | card slot: command, data 0, clock, data 3, 1, 2 | driver (`0x04308c18`); which is which inferred from the order |
| 40, 41, 48, 51 | `0x8c000170`, `0x8c000178`, `0x8c00015c`, `0x8c000164` | camera, which the phone hasn't | driver (`0x0800f774`) |
| 42 to 47, 49, 50, 52, 53 | the others from `0x8c000160` to `0x8c000190` | camera | guess |
| 54, 55 | `0x8c000154`, `0x8c000158` | I2C, which the phone doesn't use | guess: the table at `0x0002a8f8` gives both function 0 and the stronger pull-up, as the two lines of a bus need |
| 58 to 63 | `0x8c0000e8` to `0x8c0000fc` | two SIM cards | guess |
| 70 to 75 | `0x8c00012c`, `0x8c000114` to `0x8c000124` | flash | drivers (`0x040c4e20`); which line is which: not known |
| none | `0x8c000054` to `0x8c000088` | lines inside the chip | guess |
| none | `0x8c0000b4` to `0x8c0000e4` | the radio's control lines | guess |

The other 13 (1, 2, 16 to 20, 31 and 65 to 69) have no use that the code shows.

**Who changes a pin later.** All four programs were searched for the addresses, for tables of
them and for constants built from parts. In the scenarios, the cases of `tools/drivers.py` and
the extra runs of `tools/coverage.py`, only code found that way touched the block (observed):

- the card's driver, the pulls, each time the slot goes on or off (observed);
- a failed assertion, GPIO 4 and 5 (observed);
- the FM test, the SPI's lines by hand, the camera, and the PC's GPIO test,
  which can also write the whole table again (inferred, no run gets there).

Sleep and power-off change none: the sleep bits are set once, for the
hardware to follow. The commands that let a PC read or write any
register (`0x0400379a`, the menu after an assertion) can reach these too.

### DSP

The DSP (GSM baseband) shares memory at `0x30000000`. While it starts, the ARM writes
what it wants at `0x30000000` and the DSP acknowledges in `0x30000002`. Its program doesn't run
here: `dsp.py` keeps it and answers in its place, so layer 1 measures all channels and searches a
cell. It finds none, or with `--cell` one of a made-up network, and registers ([NETWORK.md](NETWORK.md)). [DSP.md](DSP.md) has the whole of it: every field and every message, the
interrupts, and what the firmware needs of a DSP to go on. Its program is CEVA TeakLite code (observed),
and so the DSP most likely a TeakLite (inferred): [DSP-CODE.md](DSP-CODE.md).

Once it runs, both talk through rings in that memory (observed for the commands, messages, frames and
levels; for blocks both ways with the made-up network; the last one inferred):

| From | Entries | Written, read | What | Function |
|---|---|---|---|---|
| `+0x000` | 26 of 22 bytes | `+0x23c`, `+0x23e` | a frame of 4.6 ms: what to receive, send or measure | `0x0402dd52` |
| `+0x240` | 4 of 62 bytes | `+0x338`, `+0x33a` | blocks to transmit | `0x0402dece` |
| `+0x33c` | 8 of 10 bytes | `+0x38c`, `+0x38e` | commands: a number and four halfwords | `0x0402dfee` |
| `+0x390` | 8 of 10 bytes | `+0x3e0`, `+0x3e2` | messages of the DSP | `0x0402e168` |
| `+0x40c` | 6 of 72 bytes | `+0x5bc`, `+0x5be` | received blocks | `0x0402e0da` |
| `+0x5c0` | 30 of 8 bytes | `+0x6b0`, `+0x6b2` | measured levels | `0x0402db60` |
| `+0xfa0` | 7 of 4 bytes | `+0xfbc`, `+0xfbe` | levels of the two receive paths | `0x0402dbe0` |

Behind them, from `+0x6f6`, samples, tables and the DSP's patch change places.
`+0xeea` has room for three more channels to measure for each of the 26 frames. The lowest five bits of a
frame say its kind: 0 nothing, 1 sleep over many frames, 2 receive, 3 receive and
send, 4 the same for a traffic channel, 5 send, 6 to 8 an access burst, 9 search a frequency burst
for 13 frames, 0xa read a synchronisation burst, 0xb measure up to six channels, 0xc search in the
idle frame of a traffic channel; 0xe and 0xf are the calibration's. The functions that send a command name its number in the
ledger.

### Clocks, resets and sleep

`syscon.py` models the resets, the gates, the memory's power and the panel's reset line,
and `audio.py` who the codec works for. [registers/clock.csv](../registers/clock.csv)
proves the others of `0x20500000` and `0x8b000000` to be storage, except the two of the
USB lines (below), and those of `0x8d200000`. The functions are in `symbols/clock.csv` and `symbols/power.csv`. All
four programs were searched, for the addresses, for tables of them, for constants built
from parts and for functions that get one as an argument; the DSP's program was not.

**Sources.** The table at `0x0002acd4` has 43, each with its rate and its parent. From the
26 MHz crystal come two PLLs, APLL at 624 MHz and CPLL at 832 MHz, and from those the
rates between 12 and 208 MHz that the blocks can take; the 32,768 Hz clock is separate.
Only one source can be switched, ADIE_CLK_26M with bit 8 of `0x82001534`. For the radio
`0x00010cb0` moves a PLL a little, through `0x8b0002f0` and `0x8b0002f4` (observed: that
it runs; inferred: what it does).

- The CPU's clock source is in bits 0 and 1 of `0x8b00004c`, and bit 2 sets the bus to 104
  MHz (observed: the firmware writes 3; inferred from `0x00010c74` and `0x00010c96`: that
  is 208 MHz, with half of it for the bus).
- The other clocks have a word each from `0x8d200000` on, with a source in the lowest bits
  and for some a divider from bit 8 on (the table below).
- The table at `0x0002ba44` has the 41 clocks, with the functions that switch, set and
  reset each.

The words that the runs use. The bits and what a number stands for are inferred, from the function that
sets it: it compares the name of a source with those it knows, in this order. What is written is observed.

| Register | Clock | Source | Divider | Set by | In the runs |
|---|---|---|---|---|---|
| `0x8d20002c` | not known | bits 0 to 2 | | `0x000034f4`, `0x00027cbc` | 2 |
| `0x8d200030` | not known | | bits 8 and 9 | the same | 1 |
| `0x8d200038` | CCIR, the camera's | bits 0 to 2 | bits 8 to 10 | `0x0001c190`, `0x0001c204` | 2: 48 MHz; 0 |
| `0x8d200040` | DCAM, the picture block's | bits 0 to 2 | | `0x08281734`, `0x040592d4`, `0x0001c130` | 3: 104 MHz, anew for each picture |
| `0x8d200044` | SDIO0, the card's | bits 0 to 2 | | `0x0001c228` | 2: 48 MHz |
| `0x8d200054` | SPI0 | bits 0 to 2 | bits 8 and 9 | `0x0001c470`, `0x0001c4f4` | 5: 104 MHz; 0 |
| `0x8d200058` | SPI1, the panel's bus | bits 0 to 2 | bits 8 and 9 | `0x0001c5b4`, `0x0001c656` | 6: 104 MHz; 0 |
| `0x8d200060` | PWM | bits 0 and 1 | | `0x0001c416`, `0x000221c0` | 1: 26 MHz |
| `0x8d200088` | LZMA | bits 0 and 1 | | `0x0002283c`, `0x0001c7f0` | 3: 208 MHz |
| `0x8d2000b8` | AUDIO, the codec's | bits 0 and 1 | | `0x0407f50e`, `0x0001c856` | 2: 26 MHz |
| `0x8d2000bc` | not known, set with the codec's | bits 0 to 2 | | `0x0407f50e` | 2 |

All of them are plain storage: the functions change their own bits and keep the others, nothing waits for a clock,
and what asks for a clock's rate gets it from the clock's object (`0x00015aaa`). No model takes its speed from them.
UART0, AUX0, USB, I2C0, I2C1, PCM, UART1 and ADI have such a word too, which no run touches.

**Resets and gates.** Four registers have two more each: 1s written 0x1000 further on set
those bits, 0x2000 further on they clear them, and 0s change nothing. No other register of
the two blocks is used that way, as nothing touches one at those distances.

| | Bits | Set | Clear |
|---|---|---|---|
| AHB resets | `0x20500040` | `0x20501040` | `0x20502040` |
| AHB clocks | `0x20500080` | `0x20501080` | `0x20502080` |
| APB resets | `0x8b000068` | `0x8b001068` | `0x8b002068` |
| APB clocks | `0x8b0000a8` | `0x8b0010a8` | `0x8b0020a8` |

What a write means is inferred from each clock's functions. Observed, over the five
scenarios and six other runs with the model: no driver touches the LCD controller, the
SPI1, LZMA, DMA, card, USB, keypad, GPIO, EIC, SIM, eFuse or ADI blocks while its bit is
clear, but for the LCD controller's last write as its clock goes off (`0x04022264`). The
picture block's registers are still touched after its clock went off (`0x082817e6`). The
clocks of the timers, the pins and the UARTs are used before they are first switched on,
so those are on after power-on (inferred); the emulator starts with all bits 0, which no
code looks at. Reading an address that clears gives 0 (inferred: `0x04058f38` reads
`0x20502080`, adds its bit and writes it back, which would otherwise stop every clock that
runs).

The bits, by the names of the table (inferred, from the functions in it, unless noted):

| Clock | AHB clock | AHB reset | | Clock | APB clock | APB reset |
|---|---|---|---|---|---|---|
| DMA | 0 | 0 | | TMR | 16, 22 | 13 |
| DCAM: camera, JPEG, converter | 1 | 1 | | TMRBK, the second timers | 1, 30 | 24 |
| CCIR, the camera's | bit 12 of `0x8b000040` | 2 | | SYSCOUNTER | 9, 21 | 12 |
| VSP: the JPEG's decoder | none | 3 | | KEYPAD | 6, 19 | 0 |
| BUSMONITOR0 | 2 | none | | GPIO_D | 7, 23 | 14 |
| USB | 4 | 4 | | EIC_D | 25, 26 | 20 |
| LCM | 6 | 6 | | SIM0 | 2 | 7 |
| SFC, the flash | 7 | 7 | | I2C0, I2C1 | 3, 31 | 9, 25 |
| EMC, the PSRAM | 8 | 5 | | UART0, UART1 | 10, 11 | 2, 3 |
| SDIO0, the card | 9 | 8 | | PWM | 4 | the PMIC's `0x82001414` |
| LCDC | 12 | 9 | | PIN | 15 | none |
| SPI0 | 14 | 11 | | PCM | 14 | 1 |
| ROTA, the rotator | 15 | 12 | | AUX0 | 17 | none |
| LZMA | 16 | 13 | | ADI | 24 | 19 |
| SPI1, the panel's bus | 19 | 15 | | GEA | 8 | 8 |
| | | | | AUDIO, the codec | 28 | 21 (`0x000208c2`) |

Not in the table: the eFuse block has clock 27 and reset 22 (`0x000214b0`, `0x0002149a`),
the voice-band codec reset 18 (`0x0407f550`), the FM tuner clock 29 and reset 23
(`0x040175f8`), with bits 9 and 21 of `0x8b0000ac` (`0x04017d14`), and the DSP reset 16
(`0x0001dbf0`). Of the resets only those of the picture block, the image rotator, the card slot,
the USB, the keypad, the UARTs, the digital EIC, the FM tuner and the DSP do something in the emulator.

**Sleep.** With nothing to run the scheduler calls `0x0001fb20`. What it does (inferred
from its code; observed where the runs say so):

1. It asks what keeps the chip awake (`0x0002004e`): the drivers' notes, a word for the
   AHB and one for the APB devices. The table at `0x0002cda4` could name registers to look
   at too, but both its lists are empty in this firmware; a third one, of six conditions
   on `0x205000d0`, `0x205000d4` and `0x8b000100`, has no reader.
2. It keeps what `0x8b0000a8` and `0x20500080` read, without bit 5 of each.
3. If no APB device is needed it stops SIM0, I2C0, I2C1, PWM, GEA, both UARTs, PCM and PIN
   (through `0x8b0020a8`), and if no AHB device is, all of the table but LCM, the flash
   and the PSRAM (through `0x20502080`). Some notes choose other kinds of sleep that stop
   the timers, the keypad, the GPIOs, the EIC, the ADI and the eFuse block too; no run got
   there.
4. It clears bits 3 to 8 of `0x8b0001c4`, so the codec's FIFOs are no longer the ARM's,
   unless a driver noted bit 3 of `0x042fc0e8`.
5. `0x0001f84c` says what the chip may switch off by itself: bits 21 and 22 of
   `0x8b0002e4`, bits 0 to 8 of `0x8b000324` and bit 12 of `0x8b000330`. It undoes that
   afterwards.
6. The code in internal SRAM at `0x40000000` sets bits 3 and 4 of `0x205000d4` if no AHB
   device is needed, and waits for an interrupt. Those bits make it a deep sleep
   (inferred).
7. It clears them, and sets the clocks it kept in step 2 through `0x8b0010a8` and
   `0x20501080`.

Without step 7 the phone would lose its clocks at the first sleep, which is how the set
registers show what they do. Observed in the runs: in a deep sleep the clocks left are
0x1c0 (AHB) and 0x47eb02c2 (APB), and only timers 0 and 1 run, which count at 32 kHz; so
it makes no difference that the emulator lets the 26 MHz ones go on.

At the start, `0x0001f6fe` lets the memory's analogue part sleep: bits 16 and 18 of
`0x8b00022c`, then bit 25 of `0x8b000274`, and it waits until bits 10 to 14 of
`0x8b000278` are 7. Waking it wants 0 there. `0x8b000274` also holds how long the hardware
waits, which `0x0001f7c8` sets to 0.

**Power-off and restart.** Switching off changes only two things here (observed): the LCD
controller's clock goes off, and bit 0 of `0x8b000224` holds the panel in reset
(`0x04001ba0`). The clocks stay on until the PMIC cuts the power ("Switching off"). A
restart (`0x00010e0c`) tells the DSP with bit 1 of `0x8b000160`, holds it in reset with
bit 16 of `0x8b001068`, and has the PMIC's watchdog do the rest (inferred). The running
mark in `0x8b000228` can't outlast that: `0x00026df0` stops at an assertion if it finds
the firmware's own.

**USB lines.** `0x000212ca` tells what is plugged in from the two data lines, bits 0 and 1
of `0x8b000240`, while it drives them through `0x8b000220` (bit 0 makes them plain inputs;
what bits 5 to 7 pull is inferred to be the lines). If bit 1 stays low at first, it is a
computer's port (3). Otherwise it pulls them another way: equal lines are a charger (1),
different ones something else (2). A wall charger joins the two lines, so in `syscon.py`
both are high while the charger is in and the pads are plain inputs. The firmware then
answers 1 (observed), and doesn't wait for a PC at the start. A computer has a resistor to
ground on each line (USB 2.0, 7.1.5), against which the phone's pull does nothing, so both read 0
with the simulated one plugged in: the firmware answers 3, and at a start by the charger
waits for a calibration tool, 15 s without a word from the computer (observed). What an
empty socket reads isn't known; the emulator gives 0. Bit 0 doesn't keep USB from working:
it is still set while the calibration tool's driver talks to the computer after such a start
(observed: `0x000212ca` leaves 1 there). `0x8b000220` also has a
bit for each SIM: how its clock stands while it is stopped (`0x04007466`).

### SIM interface (`0x89000000`)

`sim.py` models it as far as the driver (`0x04006d78` to `0x04007a7e`, and
`0x080c63fa` to `0x080c932c` above that) uses it, and is where a card plugs in, byte by
byte. The registers are listed there, and those that need no model in
[registers/sim.csv](../registers/sim.csv). There is no card unless `--sim-card` puts
the made-up one of `simcard.py` in: [SIM.md](SIM.md) has what the phone asks it for.
The runs below have a smaller one, `TestCard`.

**What is what** (inferred, from the driver and ISO 7816-3, which its steps follow;
observed: the steps themselves).

| Step | Registers | What it is |
|---|---|---|
| on, 1 (`0x080c8bbe`) | supply 10 | the card's supply, 1.8 V and then 3 V |
| on, 2 (`0x040075a0`) | bit 11 of `+0x1c`, bit 15 of `+0x18` off | the clock starts, 3.25 MHz, and the contacts are let go |
| on, 3, 20 ms later (`0x080c659c`) | bit 6 of `+0x18` | the reset contact goes up; the answer has 300 ms to come |
| idle (`0x080c660c`) | bit 11 of `+0x1c` off | the clock stops, and starts 2 ms before the next command |
| off (`0x080c66f2`) | the same bits in the order reset, clock, contacts, supply | |

A bit lasts `+0x20` periods of 26 MHz: 2976 at first, 372 clocks of the card. The driver
takes the bytes of an answer with the interrupts of bit 0 (as many as `+0x3c` says) and
bit 9 (inferred: fewer, and no more follow).

**With the test card** (observed, `tools/drivers.py sim`): the driver takes its answer to
reset, selects the file 3F00, which means a command, the card's byte that lets the data
follow, two bytes of data and two of status, and reads the card's response of 22 bytes.
Then it asks for the GSM directory, which that card hasn't, starts the card once more, asks
again and gives up; the home screen is the same as without a card. All of this goes byte
by byte through the FIFOs.

**When something is wrong** (observed, `tools/drivers.py sim-retry`):

- A card that uses the inverse convention sends 3F, which reads as 03. The driver waits
  300 ms, turns bits 0 and 1 of `+0x18` around and starts the card again. That they start
  as the direct convention is inferred: most cards use it.
- For a card that is silent after a command, bit 4 of `+0x08` comes: the driver reports an
  error, and T_P_SIM starts the card again, without end in the 14 s of the run.
- Inferred only: a wrong parity (bit 2) and a byte that the card refuses (bit 3) have
  the driver try another way too (`0x080c7ac0`, `0x080c9242`), up to a number of times. The
  model never raises them.

**The DMA.** With a card that offers a faster rate in its answer to reset, the driver
agrees to it and then sends and receives through two DMA channels, which bits 9 and 8 of
`+0x24` have the block ask for data (`0x080c7da2`, `0x040078c0`, `0x0400790c`). A
card that offers none never gets there. Observed, `tools/drivers.py sim-dma`, with a test card
that offers 512 periods of its clock for 8 bits: the driver agrees, a bit then lasts 512 periods of 26 MHz, and
each command and answer goes through channels 3 and 4. When the real block asks is not known.

**The second SIM.** The chip has one block for two cards. The driver ties it to one of
them with bits 2 and 3 of `0x8b0001e0`, and keeps `+0x18` for each (`0x080c661a`,
inferred). It takes this chip for one of that kind and switches the supply of both off at
first, but then only ever uses the first card (observed): the second has a task of its
own, T_P_SIM_2, which isn't made if NV item 0x1e7 says there is one SIM (inferred:
`0x081a4110`), and no run makes it. So it isn't modelled. For that, `Sim.insert()` would
take which card, and the model look at `0x8b0001e0`.

**Not known:** how long the block itself waits for a silent card. The model waits 9,600
bits, 1.1 s, as ISO 7816-3 has it; the driver's own timer for that is 10 ms longer
(inferred, `0x080c7da2`). If the real block says much sooner that there is no card, the
phone gives up faster than the emulator, which has the driver's 300 ms run out. Nor what
bits 7 and 8 of `+0x08` are, which the driver only clears, or `+0x28`, `+0x30` and
`+0x38`.

### SD host controller (`0x20700000`)

**No slot, but a driver.** This phone has no slot for a memory card: the maker's
guide for the Nokia 105 (2022), which is for the TA-1423 too, has none, while the
one for the Nokia 110 (2022) shows how to put a card in. The firmware doesn't know. It
has one card slot in its table (`0x04304eb8`), with pins and a supply, and the slot has no
switch: `0x040634de` always says that a card is in. So at each start SCM_TASK
switches the slot on and tries to start a card (observed). `sdio.py` models the
controller, and the slot is empty unless `--memory-card` puts the made-up card of
`sdcard.py` in.

**The block** is laid out as the SD Association's host controller standard has it
(inferred, from what the driver does with each register, `0x0408016c` to `0x04080f42`;
the registers are listed in `sdio.py`). The chip has a second set at `0x20700100`
for a slot that the driver knows and this phone doesn't use. Its own:

- one word at `+0x1fc` says which slot interrupts (`0x04080b8a`),
- bit 5 of `+0x28` is for 8 lines (`0x04080182`),
- blocks of 4 KB have bit 15 of `+0x04` (`0x04080466`),
- bit 8 of `0x20501040` and `0x20502040` resets all of it (`0x04080392`).

**An empty slot** (observed): `0x080ec154` sends command 0, which has no answer, and
then 8, 55 and 1, which get none. Each ends by line 40 with bit 16 of `+0x30`, 112 periods of
the card's clock later, 0.3 ms. It tries once more with the supply off and
on in between, 0.65 s later, and gives up: the slot counts as failed (state 1). That
an empty slot ends a command this way is inferred from the standard; the driver has it
in the table of what may go wrong with a command (`0x081529e8`).

**With the test card** (observed, `tools/drivers.py sdio`): the driver sends 0, 8,
55 and 41 until the card is ready, 2, 3, 9 and 7, goes from 375 kHz to 24 MHz,
switches to 4 lines (55 and 6), sets blocks of 512 bytes (16), switches the card to
its fast mode and the clock to 48 MHz (6), and reads sector 0 (13 and 17). All data
goes by the block's own DMA. The case then has the firmware's service write three sectors and
read them back (25, 18 and 12), and ask for the size.

**Nothing uses a card.** Above the driver only two things ask for one: an AT command
that says whether it is ready (`0x08231074`, by `0x04025b28`) and a diagnostic one
that asks for its size (`0x040638b4`, by `0x04025b44`), both for a PC. The service has no
other caller (inferred, from a search for calls, veneers and pointers). So the home
screen is the same with a card, and nothing sees the files on it.

**Not known:** what the block says it can do in `+0x40` and `+0x48`
([registers/sdio.csv](../registers/sdio.csv)): the driver reads both and never
looks at them again. The clock's source is taken as 48 MHz, the only one that the
driver asks for (`0x04080ce8`). Wrong checksums and data that doesn't come are
errors that the model never raises. A card's supply (`0x040801f4`) does nothing to
the test card: command 0 starts it again.

### USB (`0x90000000`)

`usb.py` models the device controller as far as the firmware uses it and is where a computer
plugs in; `usbhost.py` is a small simulated one. It is there only with `--computer`, or
`--keys MS:computer:HOLD`. It resets the bus, reads the descriptors, sets an address and a
configuration, and writes to `out/usb.log` what it asked. The registers are listed in
`usb.py`, and [registers/usb.csv](../registers/usb.csv) has the one that needs no model.

The firmware has four drivers for the block, each with its own code: the phone's
(`0x0400956c`), the calibration tool's (`0x0402aed2`), the boot ROM's
(`bootrom:0x0000169c`) and the first boot stage's (`boot1:0x40000a04`). The first three
enumerate with the simulated computer (observed), the last does the same as the boot ROM's
by its code. What their registers do is inferred from what all four want of them, as no real
block answered.

**Endpoints.** 0 for requests, 1 and 3 to send, 2 and 4 to receive, all four bulk with 64 bytes a
packet (observed: the descriptors). The driver counts the FIFOs instead, 0 to 5, so its
"endpoint 5" (`0x040087e8`), and that of the ledger, is the computer's endpoint 4.

**What the computer sees.** Power on the cable, the supply of the lines (bit 0 of
`0x8200147c`), bit 0 of `+0x00` and bit 5 of `0x8b000220` have to be there; inferred: the boot ROM does
no more than set the last two, and the calibration tool and the driver end by the supply.
Bit 1 of `+0x00` isn't that: the driver sets it (`0x0400954c`), but the disk clears it while it runs
(`0x0403b050`), and the boot ROM never sets it. What it is isn't known, nor what `+0x28` is.

**Interrupts.** The handler (`0x04008928`) turns line 37 off, clears what it saw and sends it to the
thread T_SX_UDC_SRV, which does the work and turns the line on again (observed). A bulk
endpoint starts to work only when the computer has asked in vain: bit 12 or 13 of its interrupts
says so, and only then does the driver fill the FIFO, or let the packet come (`0x040084ce`,
`0x040085ca`; observed). The disk's data goes through the DMA (`0x04007c9c` to
`0x04007f02`; observed), and so does what the second serial port sends, if it is more than 64
bytes (inferred: `0x04008c60`).

**The functions the phone offers.** A kind of device is started by its number in
`0x0403b6da` and stopped in `0x0403b734`; T_USBSERVICE_HANDLER does it.

| Function | The computer sees | Started when |
|---|---|---|
| Serial, kinds 2 and 4 (`0x0409a64c`) | `1782:3d00`, two interfaces of the maker's own class: the first is the port for AT commands (endpoints 1, 2), the second the one for the log (3, 4) | the computer resets the bus for the first time (`0x040254fa`): always, without a question. 4 is the same table, which the applications start when a log is wanted (`0x081d29b0`) |
| Disk, kind 1 (`0x0409a6b4`) | `1782:4d01`, one interface of the class mass storage, for the volumes that are there: with none, as here and with `--memory-card` too, it says five and none is ready (`0x0403abac`) | by nothing in reach of the user: the only code that starts it is `0x081d2a4c`, for an entry that no code puts in the menu (`0x08037fdc`). It enumerates and answers commands when the case `usb-disk` starts it |
| Calibration tool (`0x0402aed2`) | `1782:4d00`, one interface of the maker's own class | the phone is started by the charger and the lines look like a computer's (`0x040263cc`): for up to 30 s, or 15 s if the computer opens nothing |
| Download (`bootrom:0x000016ec`, `boot1:0x40000a80`) | the same `1782:4d00` | a boot key or strap, [BOOT.md](BOOT.md) |

What the computer sees and when the serial kind and the calibration tool start is observed, the
disk's and the boot ROM's with the phone made to start them. Inferred from the code: that nothing else starts the
disk, kind 4, and what the second serial port is for (`0x0403a124`). The case `usb` of `tools/drivers.py` has the computer
open both ports; the first answers `AT` with six bytes. `usb-disk` starts the disk by its own
function and asks what it is, whether it is ready and why not. A command that fails is
answered with the bytes of the status's mark and of its length in the wrong order (`0x040651b4`), which a computer
may take for an error of the device. The boot ROM's download answers the tool's first byte.

The phone connects twice: the first reset of the bus only tells it that a computer and not a
charger is there, so it goes away and comes back as a serial port (observed). With its
log setting at 1 (`0x0400c648`; 0x35 in the phone's own settings) it also asks "Charging only" or
"USB Log" (observed, with the setting forced); neither changes the kind that runs
(inferred: `0x080380ac`).

**Not modelled**, as nothing shows it or no code needs it: suspend and resume (bits 1 and 2 of
`+0x18`), errors on the bus, high speed, for which the disk has descriptors that the phone never asks for
(`0x0402588a`), and `+0x1c` of the endpoints, which the driver sets to 400 before a transfer by DMA. How
long the block itself takes for anything isn't known: the computer moves four packets a ms.

### UARTs (`0x83000000`, `0x84000000`)

`uart.py` models both, and its docstring has the registers, which the driver (`0x0402a1e8` to
`0x0402a8f8`) shows. Two names here come from Linux's sprd_serial driver, whose layout is the
same: the bits for flow control, and the time after which bit 13 of `+0x08` comes. That one matters: the
firmware wants 48 bytes before bit 0 interrupts (`0x000207c4`), so a typed line only shows by it.

**What the phone sends by itself** (observed; `out/uart0.log` and `out/uart1.log` have it):

| When | UART 0 | UART 1 | From |
|---|---|---|---|
| boot ROM | five times 0x55, a question for a download tool | the same | `bootrom:0x00001ca4` |
| first stage | the same again | a few lines of text: the flash's ID and size, and how long the check of the image took | `boot1:0x40000350`, `boot1:0x40003ad0` |
| kernel start | 8 bytes between two 0x7e, a question for the calibration tool, which has 500 ms to answer with 10 bytes | | `0x04026264`, `0x04026346` |

All of it goes at 115,200 baud. The first stage waits for each byte, 87 us, which makes the boot 16 ms longer than
if they were gone at once. After that both are silent.

**The two serial ports.** What talks to a user is a layer above (`0x04005c7e`): port 0 takes AT
commands, port 1 packets of the diagnostic task. Each gets a device by its number: 0 and 1 are the UARTs, 4
and 5 the USB, 0xff none (`0x04096e2c`, `0x04027020`). At the start the numbers come from two bytes of the production
settings, NV item 0x16: `+0xa0` for port 1 and `+0xa1` for port 0 (`0x04025f1e`, `0x04025f34`). This phone
has 0xff in both (observed), so no port is open until a computer on the USB takes them. `--serial-ports` gives a port that was to
get none the UART with its own number, as it is opened. It changes nothing in the settings. With a
0 and a 1 in the two bytes a real phone should do the same (inferred); on which pins isn't known.

What works then (observed, `uart` and `assertion` of `tools/drivers.py`):

- **UART 0, AT commands**: a line that ends with `\r`. `AT` is answered with `OK`. Nothing is echoed until `ATE1`, as `0x0400687c`
  is called with 0.
- **UART 1, diagnostic packets** (`0x0403bdb0`, `0x04003a12`): between two 0x7e, a number (4 bytes), the size with
  this head (2), a command and a byte for its kind, then data; 0x7e and 0x7d in it become 0x7d and the byte with bit 5 turned.
  Command 0 gives the version, and 0x68 takes an AT command as its data. The answers have the same form and go out by the DMA.
- **UART 1, the menu of an assertion**, with the log on: texts, each in a packet of kind 0xff. A
  command is its key and `\n`: `6` lists the threads, `5` the memory pools, `c` sends the log. The menu can
  also send all memory and the NV, which hold what is private on the phone.

**The log.** Nothing in this firmware prints a running log: the drivers' IDs go to the ring in the RAM ([DRIVERS.md](DRIVERS.md),
"The log and the assertions"), and only while the byte at `0x04318720` is 1. It is in NV item 0x15, behind the
words of the 100 channels (`0x0400c5d4`), and 0x35 in this phone. One of the engineering windows sets it (`0x0400c65a`, called
from `0x0818c638`; inferred), but how to open that one wasn't found. `--force 1200:0x4318720=1` does it for a
run. What leaves the phone by itself is still nothing: the ring goes out with command `c` of the menu, `0x288` bytes into the
16 KB that `0x0400457c` sends (observed).

**Not known**, and a decision of the model (`uart.py` lists them): when exactly the block asks the DMA for more, whether the
count of `+0x0c` includes the byte that is on its way, and what the time in `+0x1c` counts. Not modelled:
errors of a byte, a break, the loop back (`0x0402a7e4`, which nothing calls), a third way to set the block up with
`+0x30` to `+0x38`, which no caller asks for, and that the block hears nothing while its clock is off. A sleeping phone may
miss what is typed, as the ports are opened without a line that wakes the chip ("Digital EIC").

### Blocks without a model

The emulator answers these with the value that was written last. Observed: what
the firmware writes and reads, in the cases of `tools/drivers.py`. Inferred:
what it means, from the code, since no real device answered. Each entry says why no
scenario needs a model of it. I2C, which the phone doesn't use either, has a section of its own.

- **PCM port** `0x8f000000` (line 39, IIS by name), a serial port for sound: samples `+0x00` and
  `+0x02`, settings `+0x08` to `+0x14`, enable `+0x18`, clear `+0x1c` (`0x0406548c`). At the start `0x04065664`
  turns its line and its enable bits off, and that is all that happens (observed): nothing sets one of the bits, as
  both functions for them, `0x04065850` and `0x04065866`, are only called with 0. The samples would go by the
  DMA. `0x040656ac` starts it for an audio device named PCMDEV, which no run opens; the phone's own sound goes to the
  voice-band codec ("Sound"). So `+0x18` is plain storage ([registers/audio.csv](../registers/audio.csv)).
- **PWM** `0x88000000`, channels 0x20 apart (`0x000221c0`). It is one of the ways to drive a light
  (`0x04015258`), which this phone doesn't take: its backlight is set in the PMIC's `0x8200153c` (observed). Only
  the block's clock is set up at the start.
- **Ciphering for GPRS** `0x8d101000` (IRQ 23): bit 5 of `+0x00` starts, 0 to
  `+0x20` clears the interrupt, result at `+0x28`, `+0x2c` and `+0x34`
  (`0x0002191e`, `0x000218dc`). `0x0002192a` opens the driver, but nothing gives it work or
  turns its line on: the made-up network has no packet data to cipher.
- **EICs** `0x8a0010a0` and `0x8a0010c0` (IRQ 11): 8 lines each
  (`0x0403e2e8`), of which nothing opens one ("Digital EIC"), so none can interrupt.
- **Parallel LCD bus** `0x20800000`, LCM in the table of clocks ("Clocks, resets and
  sleep"): bit 1 of `+0x08` while it is busy, and a word to write for each of four
  chip selects, `+0x10` to `+0x40`: 0x28 or 1, to start a picture. Dead on this phone
  (inferred): the only code that uses it is `0x00021d78`, which only `0x040209f0`
  calls, for a panel whose record has another bus than 5. All six records at
  `0x04301400` have 5, for which `0x0002213a` starts SPI1 instead (observed), and there is no second
  display (`0x0403797c`). The firmware turns the block's clock on all the same.
- **DSP to ARM** (FIQ 21): what it wants at `+0x10` of `0x30000fe0` and one more
  word behind it, the answer at `+0x14`. 0xffff is a failed check of the DSP's,
  5 and 0x6a how long the chip may sleep (`0x04009934`). The DSP's program doesn't run here, and
  `dsp.py` never asks.

## Boot requirements

A normal boot powers off unless:

1. the power key is held until a check about 1.3 s after reset
   (`--power-key-ms`, default 3000),
2. battery detect (PMIC EIC bit 8) is high,
3. the battery voltage reads ≥ 3380 mV,
4. the periodic ADC check reads inside its window.

Useful breakpoints when the phone shuts down: user `0x080034b8` (message
then 3 s power-off timer), kernel `0x0400425e` (power down), flash
`0x10e0a` (final loop).

## Switching off

Holding the red key opens the power menu, and holding on chooses Switch
off!: the goodbye screen, then flash `0x10d5c` sets the power-down bit of
each supply (`0x82001438`..`9c`), unlocks `0x82001588` with `0x6e7f` and
writes `0x1f` to `0x82001418`, and spins at `0x10e0a`. That register has the
power-down bits of single supplies too (the table under "PMIC"), so the emulator
takes all five at once, unlocked, as the chip cutting its power, and ends the
run. Switching on is a cold boot with the power key
held, from the flash as it was saved.
