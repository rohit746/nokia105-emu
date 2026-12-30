# Changing the firmware

How to change something in the firmware of the Nokia 105 (TA-1423), build the flash again and
start it in the emulator, how much room there is, and what the phone checks of a changed image.
`tools/patch.py` does it with three changes of ours, and `make patch`, a part of `make test`, looks for
each on the emulated screen. Nothing here was tried on the phone: that is issue #74, and
[the last part](#what-stands-in-the-way-on-the-phone) says what is missing for it.

**Observed** means that `tools/patch.py check` or the run named shows it in the emulator; **inferred** that it is
read from the code or follows from something else.

A built image is the firmware's, and one made from your dump has your messages and serial number in it too. Keep it to
yourself, as the dump. What belongs in this repository are the changes, not the image.

## In short

    .venv/bin/python -I tools/patch.py build out/patched.bin            # all three changes, or name some
    ./run.sh --state out/patched.bin                                    # start it

`build` reads the dump and writes the new flash to a file that git has to ignore. It doesn't overwrite one. The phone
saves its settings to the same file, as always with `--state`. The dump stays as it is.

| Change | What | Where it shows (observed) |
|---|---|---|
| `string` | the main menu's name for its first item, 8 letters, becomes 13 | the title of the main menu |
| `image` | the calendar's icon becomes a wheel of colours, 42 by 38 dots, drawn by `wheel()` | the main menu |
| `function` | `0x08191cb8`, which writes a date, becomes ours in C: year, ISO week and weekday | under the clock of the home screen: `2022-W52-7` for 01.01.2023 |

`check` starts six phones that have nothing of their owner: the unchanged one, one for each change, one with all three, and
one with all three and no room left. It needs that

- the unchanged phone shows none of the three effects;
- each change alone shows its own and no other, and not one dot differs outside of the line of text or the picture that
  was changed;
- all together give the home screen of the one and the main menu of the two others, dot for dot;
- the first stage and the storage are the same bytes as before, and the dump has the same SHA-256 before and after.

`--screens DIR` saves the screens.

## Making a change

1. **Take it apart**: `flashimage.Image.decode(flash)`, and `resources.decode(image.rsrc)` for what is in the resources.
2. **Change it**, with one of these:

   | | |
   |---|---|
   | `text_set(found, number, text)` | a text by its number ([RESOURCES.md](RESOURCES.md#the-number-of-an-entry)), as long as it likes. A text that another number shares becomes one of its own |
   | `picture_set(found, number, rows)` | a picture from rows of (red, green, blue, strength), as large as the old one, with 255 colours at most |
   | `function_replace(image, name, code)` | a function of `user` by its name in the ledger |

3. **Build it**: `resources.encode(found)`, then `image.encode(flash)`. All offsets, sizes and tables are worked out anew, and what
   is behind something that grew moves. The storage and the copy of the identities in the first stage come from the flash given.

**A function.** The code goes to a page of its own behind the last one of `user`, so it can have any length. The old
function starts with a jump there, 12 bytes for Thumb code (14 at an odd halfword) and 8 for ARM, which leaves every register as it
was; the rest of the old function is never reached. The C file has one function, `run()`, that takes and gives
what the old one does. It is compiled for the ARM without a linker, so it can't have constant tables or call a library, division by a
variable included. A function of the firmware can be called by its address, with bit 0 set for Thumb. No
other page of `user` changes, but for the filling behind the old last one.

Only `user` works this way. Code that runs before paging is set up, and what paging itself uses, can't jump there.

## How much room there is

| | Used | Most | Why |
|---|---:|---:|---|
| the image | 3,578,004 | 3,636,224 | its end, `0x00379c94`, and the parameter sector at `0x00388000`: 58,220 bytes are free, packed |
| `user`, unpacked | 2,935,028 | 5,242,880 | its region in the table at `0x00028ab4` |
| `rsrc`, unpacked | 2,355,816 | 4,194,304 | the same |
| the kernel, unpacked | 771,604 | 771,604 | the code that unpacks it has the size as a constant and ends in an assertion above it, at `iram:0x400001d0` (observed) |
| the first stage | 53,436 | 65,536 | the secure header at `0x00010000` |

`Image.encode()` refuses what is larger, except that it takes a new kernel as long as the one it was decoded with.

- **The room in the flash runs out first.** What counts is packed: code and texts take about 60% and 50% of their size, a picture
  that is packed already all of it.
- **A page's stream can be longer than the page.** The longest of the maker's is 4,136 bytes for 4,096. One of random
  bytes takes about 4,180. The code that would copy a stream before it is decoded has room for 5,120, but isn't used here
  (inferred, `0x00020f90`).
- **A part can have more pages.** The number is in its header, and the kernel's memory for the table of their places is
  asked for by that number (`0x00018240`). In the run without room `user` has 14 more, and 1,732 bytes are left (observed).
- **A page can't lie somewhere else on its own.** Its length is where the next one starts less where it starts itself (`0x00018848`).
  So what grows moves all that follows, up to the end of the image.
- **The kernel can get smaller but not larger**, unless the constant in iram0 is changed as well. Behind it 16,876 bytes of
  the PSRAM, up to kern_data at `0x040c0800`, are free: no run touched them, but nothing longer was tried (inferred).

What the changes do to the image (observed):

| | Packed | Pages whose stream grew | The image ends | Sectors of 32 KB that differ |
|---|---:|---|---:|---:|
| `string` | `rsrc` +76 | 127 | +76 | 51 |
| `image` | `rsrc` +1,164 | 286, one of them by 616 bytes | +1,164 | 51 |
| `function` | `user` +556 | 2, and 1 new page | +560 | 76 |
| all three | +2,060 | 290, one of them by 620, and 1 new page | +2,064 | 76 |

An entry of the resources that grows moves the others, so the pages behind it are cut in other places and many streams change a
little. The numbers of the function depend on the compiler by a few bytes.

## What the start checks

| | Checked by | When | A changed image |
|---|---|---|---|
| the mark of the boot header | `bootrom:0x000020b8` | always; without it, download mode | has it |
| the SHA-1 of the first stage, up to `0x0000d0bc` | `bootrom:0x00002160`, against the fuses | only with secure boot | passes, as long as the first stage is the old one |
| the RSA signature of the image, from `0x00010400` to its end | `boot1:0x04231478`, with the key at `0x000002dc` | only with secure boot | **fails** |
| the tags of the containers and their parts | `0x00022956`, `0x00018240` | always | has them |
| the kernel: its stream's first byte, its size, what was decoded | `0x00022a38`, `iram:0x400001a0` | always | right, if it isn't longer |
| a page | nobody: `0x0001847c` doesn't look at what the decoder says (inferred) | | |
| the copies of the identities | `0x0800ae2c` | only with secure boot | has them |
| the version of the storage's data, against the firmware's | `0x0402d4dc` | always | the same |

**Secure boot is a matter of the fuses**: the boot ROM (`bootrom:0x00002112`) and the first stage (`boot1:0x042311a8`) ask
them, and with the fuses clear neither looks at a hash or a signature. So
**nothing has to be switched off.** The changed image starts in the emulator with the boot ROM and the first stage
as they are, and the emulator has no switch for it. There is no other check: up to the main menu the CPU reads the block with the
signature once, to copy it, and of all the compressed streams only the first word of the kernel's. The rest goes to
the LZMA engine alone (observed). So no sum over them can be made.

What happens when the fuses are set, to the hash of this phone's first stage (observed):

| Image | |
|---|---|
| unchanged | starts: its signature is good |
| changed, first stage as it was | the ROM lets the first stage start; that finds the signature wrong and stays in the loop at `0x00001410` |
| changed, with another key in the first stage, as somebody who signs it needs | the ROM finds the first stage changed and stays in the loop at `bootrom:0x00001c36` |

There is no way around both: the key is in what the hash covers. On such a phone only the maker can change the image.

**This phone's fuses are clear** (inferred). The dump doesn't have them, and the emulator's are made up. But the dump was made
by a loader that the maker never signed, sent in download mode ([DUMPING.md](DUMPING.md)). With secure boot the boot ROM goes past
its download mode, and the first stage's stops when what it was sent has no good signature (`boot1:0x40000c18`).
It did run, so neither found secure boot on.

## What stands in the way on the phone

The checks don't. For issue #74 these are open:

1. **The way back was never tried.** The dump was read, and nothing was ever written. Before anything else: write a sector with
   what it already holds, read it back, and know that download mode still comes with a flash that doesn't start. The boot ROM is
   not in the flash and takes the key or a flash without a boot header for it (observed in the emulator, [BOOT.md](BOOT.md#boot-rom)), so
   it should (inferred).
2. **The fuses were not read**, only concluded from the dump. If they were set after all, a changed image ends in a loop, and the
   phone needs the old one back. They can be read through the same loader first.
3. **A change rewrites much.** 51 to 76 of the 113 sectors in front of the storage differ, because everything behind a page that grows
   moves. A smallest change leaves the size of every stream as it is, and one or two sectors differ. `tools/patch.py` doesn't look for one.
4. **What must not be written**: the first stage with the copy of the identities at `0x00000058` to `0x00000078`, and everything from
   `0x00388000` on. The changes here differ in neither (observed), but a tool that erases more than it is told would lose it. A second dump
   (issue #72) right before is the one to go back to: the storage has changed since the first.
5. **The LZMA engine is the chip's**, and the emulator decodes in software. Our encoder makes the maker's streams byte for byte, so its
   others should do (inferred). A stream longer than the maker's 4,136 bytes was never decoded by the chip.
6. **The emulator shows less than the phone does**: timing, the memory's settings and the radio are models. A change that works here
   can still fail there.
7. **The owner's yes**, for each step.
