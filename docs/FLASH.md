# The flash, byte by byte

The 4 MB NOR flash (4,194,304 bytes) of the Nokia 105 TA-1423, as the firmware
the [README](../README.md) names lays it out. [flash-map.csv](flash-map.csv) has
every byte in a named range: where it starts and ends, its kind, a name and
the evidence. `tools/flashmap.py` checks that the ranges cover the flash with
no gap and no overlap, and, given a dump, that the dump agrees: it follows the
firmware's own tables and headers from a few fixed places, decodes every
compressed stream, and needs each range it finds in the map with the same
bounds. `make unit` runs it; without a dump only the first half.

The map holds addresses, sizes and names, nothing of the dump. "Observed"
means seen in the scenarios of `tests/regress.py`; "inferred" means read from
the code or the layout without a run that shows it.

## In short

| Flash | What |
|---|---|
| `0x00000000`-`0x00004e6c` | the first boot stage, run from the flash: vectors, the header the boot ROM checks, the IMEI backup, a public key, a table of flash chips, the flash layout, its code and scatter-load table |
| `0x00004e6c`-`0x0000d0bc` | what the first stage copies and decodes to PSRAM and internal SRAM |
| `0x0000d0bc`-`0x00010400` | erased, a secure-boot header and the image's signature |
| `0x00010400`-`0x0002d8e4` | the firmware (ps), run from the flash: vectors, chip table, flash layout, image header, code, scatter-load table |
| `0x0002d8e4`-`0x00038380` | what ps's scatter-load copies and decodes: kern_data, kern_data2, iram0, iram2 |
| `0x00038380`-`0x0030e0f8` | the MMI container: user and rsrc, in 4 KB pages |
| `0x0030e0f8`-`0x00379c94` | the kernel's container |
| `0x00379c94`-`0x00388000` | free: erased, and nothing reads it |
| `0x00388000`-`0x00400000` | the phone's saved state |

Bytes by kind:

| Kind | Bytes | |
|---|---:|---|
| boot | 17,972 | the first boot stage, run from the flash |
| code | 118,796 | the firmware's code and constants, run from the flash |
| image | 57,324 | copied as it is to RAM at boot |
| compressed | 3,428,688 | compressed streams, decoded to RAM |
| header | 1,612 | headers, descriptors, a key and a signature |
| table | 7,428 | tables that a loader reads |
| storage | 491,552 | the saved state |
| free | 58,220 | erased, and nothing reads it |
| padding | 12,712 | erased, up to an object at a fixed or aligned address |
| unknown | 0 | none left |

Inside the parts that run from the flash, which bytes are code and which are
data is a matter of the Code discovery track (#22), not of this map.

## The layout

The firmware takes the places of its areas from a flash layout, chosen by
the flash chip's ID from a table of chips (observed: kern_data `0x040c486c`
looks the chip up in the table at `0x00010464`, whose address kern_data
`0x040c489c` holds, and kern_data `0x040c418a` reads the layout at
`0x000107c4`). There are two layouts of 0x44 bytes, for flashes with sectors
of 32 KB and of 64 KB; this phone's chip has the first. The words that matter:

| Offset | Value | |
|---|---|---|
| +0x04 | 13 | sectors of the running NV |
| +0x0c | 0x8000 | the sector size |
| +0x14, +0x18 | `0x00398000`, the flash's end | the running NV |
| +0x1c | `0x00390000` | the fixed NV |
| +0x20 | `0x00397c00` | product information |
| +0x34 | `0x00388000` | the parameter sector |
| +0x38 | `0x00010400` | the image: where the first stage jumps to |

The first stage has its own copy of the chip table and the layouts (at
`0x00000400` and `0x00000760`, the same bytes): `boot1:0x40008c88` looks the
chip up, and `boot1:0x4000670c` and `boot1:0x40008b0c` read the layout
(observed).

## The image and its container

The image starts at `0x00010400`. In front of it, `0x00010200` holds a block of
0x200 bytes that the first stage copies at `0x000013d0` before it passes the
image and the key at `0x000002dc` to the check at `0x00004834` (observed; no
run reads the key). The block holds the size of the
image, which ends it at `0x00379c94`, the end of the kernel's descriptor. The
0x200 bytes before it are a header whose fields name that block; nothing reads
it in a run (inferred).

The image header at `0x0001084c` (its address is at `0x00014804`) has two
offsets from the image's start: the kernel's container at +0x08 (observed: read
at `0x000228d6`) and the MMI container at +0x0c (kern_data `0x040c4200`). It
ends with the same tag as the boot header at `0x00000020`.

A **container** starts with a 16-byte header: a tag, 0, its size and the
number of descriptors, 1 and 2 here (observed: `0x0002297a` reads the
kernel's, `0x000182a4` copies the MMI's; the number is inferred from the
descriptors that follow).
Descriptors follow it at the size:

- the kernel's (0x28 bytes at `0x00379c6c`, observed: `0x00022992` to
  `0x000229bc`): a tag, a name, then where the stream starts in the container
  (+0x08), its size (+0x0c) and the size it decodes to (+0x10). The stream is
  LZMA in Spreadtrum's variant (`lzma_engine.py`), then erased bytes to a
  word.
- the MMI container's: two of 0x14 bytes at `0x0030e0d0`, for user and rsrc
  (observed: `0x000182dc` copies each): a tag, a name, then where the part
  starts in the container, its size and the page size, 0x1000.

A **part in pages** (user at `0x00038390`, rsrc at `0x001fb984`) has a
16-byte header with the size of its streams and the number of pages, the
streams, and a table of where each starts, from the part's header (observed:
`0x0001883c` copies the header and, 4 bytes a page, the table). Each stream
is one page in Spreadtrum's LZMA variant, followed by up to 3 bytes to a
word. user has 717 pages, rsrc 576; all of them decode to the size of the
segment in `tools/segments.py`.

## What loads at boot

| What | To | From the flash | Format | Done by |
|---|---|---|---|---|
| boot1 psram | `boot1:0x04230450` | `0x00004e6c`-`0x00006280` | copied | `0x00000888`, from the table at `0x00004ccc` |
| boot1 psram_data | `boot1:0x04231864` | `0x00006280`-`0x000062b8` | copied | `0x00000888` |
| boot1 iram0 | `boot1:0x40000000` | `0x000062b8`-`0x00007020` | copied | `0x00000888` |
| boot1 iram0_data | `boot1:0x40000d68` | `0x00007020`-`0x00007034` | copied | `0x00000888` |
| boot1 iram3 | `boot1:0x40003000` | `0x00007034`-`0x0000d034` | copied | `0x00000888` |
| boot1 iram9 | `boot1:0x40009000` | `0x0000d034`-`0x0000d0bc` | the linker's compression | `0x0000082c` |
| kern_data | `0x040c0800` | `0x0002d8e4`-`0x000333ec` | copied | `0x000109ec`, from the table at `0x0002d748` |
| kern_data2 | `0x042f8b08` | `0x000333ec`-`0x00038064` | the linker's compression | `0x00010990` |
| iram0 | `0x40000000` | `0x00038064`-`0x00038354` | copied | `0x000109ec` |
| iram2 | `0x40002000` | `0x00038354`-`0x00038380` | copied | `0x000109ec` |
| kern | `0x04000000` | `0x0030e108`-`0x00379c6c` | LZMA | `0x0002269c`, the LZMA engine's driver |
| kern's own stream | `0x04242300`, 105,376 bytes | none: 25,275 bytes of kern from `0x0409b0d4` | LZMA | `0x0002269c` |
| user | `0x08000000`, paged | `0x000383a0`-`0x001fae50` | LZMA, a stream a page | `0x0002269c`, from the abort handler, a 1 KB window of the page |
| rsrc | `0x08500000`, paged | `0x001fb994`-`0x0030d7d0` | LZMA, a stream a page | `0x0002269c`, a whole page to a frame from `0x043b0000` on |

All observed, in every scenario. The linker's compression (the same code at
`0x0000082c` and `0x00010990`; `tools/flashmap.py`'s `unpack()`): a token byte
whose low 3 bits are 1 plus the literals that follow and whose high 4 bits are
a length, with 0 in either meaning the next byte has it; with bit 3 set, the
length plus 2 bytes come from as far back as the next byte says, else the
length in zeros. Both images decode to exactly the size in their table.

`tools/flashimage.py` takes all of this apart and builds it again, byte for byte, the compressed
streams too ([FORMATS.md](FORMATS.md#the-firmwares-image)). [PATCHING.md](PATCHING.md) says how to change something in it, and
how much it can grow.

The kernel's own stream, 25,275 bytes inside kern, is decoded at every boot
(5 of 5 scenarios); it comes out of kern's stream, so it has no range of its
own in the flash. It holds the programs of the DSP (`tools/dspimage.py`).

## Saved state

Structure only: the contents hold the owner's messages, serial number and
IMEI, and are never printed, tested with or committed.

- **IMEI backup**, `0x00000058`-`0x00000078`: 32 bytes inside the first boot
  stage, immediately after the boot header (`0x00000020`-`0x00000058`; its
  `0x00000028`-`0x00000058` part ends with `TAIL` at `0x00000054`, checked by
  `0x000147e4` and `boot1:0x40005fd8`) and before the erased `0x00000078`-`0x000002dc`
  remainder of a 0x284-byte area up to `boot_key` at `0x000002dc`. At boot,
  kern `0x0400322c` calls user `0x0800ae2c`, which calls user `0x081ed588` and
  `0x080c9940` to copy the first 64 KB of flash to `0x0437bc4c` and save the
  word count at `0x00000024` (`0x080c9958`), then calls user `0x0806c37a`
  (`0x0806c2a0`) to test whether efuse secure boot is enabled (observed:
  returns 0 in the emulator, so the comparison is skipped). When efuse secure
  boot is set, user `0x0800adec` reads four 8-byte NV items (IDs 5, 377, 390
  and 484 from the table at user `0x08117038` through kern `0x0400d9b6`;
  observed: user `0x0807d88a` and `0x080804ac` read 5 and 377 as the phone's
  two IMEIs), and user `0x0800ada8` reads 0x20 bytes from `+0x58` of the flash
  copy through user `0x081ed5cc` and `0x080c996c` (which caps type 2 at 0x284
  bytes, `0x00000058`-`0x000002dc`) and compares the four 8-byte blocks for
  kern `0x0400f69a` (via user `0x0800ae94`, inferred). Before efuse secure boot
  is set, user `0x0800ae62` writes those 32 bytes through user `0x081ed626` and
  `0x080c99a4` (patching `0x0437bc4c` at `+0x58` and writing the first sector
  back through kern_data `0x040c3fd2` and `0x040c3b4e`), and `bootrom:0x00001c2c`
  hashes `0x00000000` to `0x0000d0bc` (the word count at `0x00000024`) at
  `bootrom:0x00002160` against the efuse hash, binding the copy against
  tampering (inferred).
- **Parameter sector**, `0x00388000`, one 32 KB sector: a record of 0x1a18
  bytes at its start (the size is the constant at user `0x080f9788`) for the SIM
  lock (inferred: the AT command +SPSIMLOCKDATAWRITE and those beside it lead
  there). User `0x080f96bc` reads its fields (observed) through the flash read at
  kern_data `0x040c3834`, at the address kern_data `0x040c40b6` returns, the
  layout's +0x34; user `0x080f9706` changes a copy, erases the sector and writes
  it (inferred: no run does). Its fields, by who asks for them (inferred):

  | At | Size | |
  |---|---:|---|
  | 0x008 | 0x208 | a key |
  | 0x210 | 0x100 | a signature, or as long as one |
  | 0x310 | 0x140 | goes into what a signature is checked over |
  | 0x450 | 0x20 | goes into it too |
  | 0x470 | 0x20 | is written, and nothing reads it |
  | 0x490 | 4 | how many bytes of the next field count |
  | 0x494 | 0x14ec | the lock's settings |
  | 0x1980 | 0x96 | as long as the block with the phone's two IMEIs that goes into it; is written, and nothing reads it |

- **Fixed NV**, `0x00390000`-`0x00397c00`: a CRC-16 (kern `0x0403c158`) from the
  third byte to the end of the items, a number, and the items: a 16-bit id, a
  16-bit length and the data, to a word, up to the id 0xffff (observed: kern
  `0x0400d88e` walks them). The sector's last four halfwords, behind the product
  information, are the length of all that, the CRC-16 of the product information,
  where that is, and a mark: 0x1812 when all is well. A change of an item writes
  the whole sector twice (kern `0x0405f1a6`, inferred): to the first sector of the
  running NV with the mark 0x3a3e, then to its place with 0x7e7f, and both get
  0x1812 at the end, so that a start can finish it (kern `0x0405f0d2`). Two
  running items, 0x18e and 0x18d, have a copy of both parts, from which a damaged
  sector is made again (kern `0x0405f69e`).
- **Product information** (our name), `0x00397c00`-`0x00398000`: 1 KB with a
  field of its own in the layout, which kern_data `0x040c41b2` reads; kern
  `0x0405ef4c` reads it with the fixed NV, the whole sector (observed). It is what
  the factory's stations noted (inferred, from kern `0x04037830`): "90PS", two
  serial numbers of 0x18 bytes, how many stations there are, 11 names of 10 bytes
  from +0x38 on, and at +0xfe a bit for each with how it went: 1 for passed and 0
  for not done, or, when the byte at +0xdb isn't 0, 0 for passed and 1 for failed,
  or for not done where the station's bit at +0xfc is 1. The last 8
  of the 1 KB are the sector's four halfwords.
- **Running NV**, `0x00398000` to the end: 13 sectors of 32 KB. Kern_data
  `0x040c3654` and `0x040c39e6` scan them up to their last halfwords, and
  kern_data `0x040c5016` writes a halfword and reads it back (observed). A run
  changes the sectors with 32 KB block erases and page programs (the SPI
  commands 0x52 and 0x02, observed), and nothing else in the flash.
  [HARDWARE.md](HARDWARE.md#flash-and-saved-state) says how an item is stored there and how a
  sector is cleaned. One sector can have records of many items, most of them
  deleted. A deleted record keeps what it held until its sector is erased, so
  deleting a message or a contact on the phone doesn't take it out of a dump.

The fixed NV and the product information share the sector before the running
NV; the parameter sector is the one before that. Every byte of the 4 MB flash
is accounted for.

### Who owns which item

[nv-items.csv](nv-items.csv) has every item number, each in one row:

| Column | |
|---|---|
| `first`, `last` | the items of the row: 500 places for messages are one row |
| `size` | the bytes of each; empty when nothing says |
| `fixed` | `yes` when the fixed NV of this phone has it |
| `name` | ours; empty when it isn't known well enough for one |
| `owner` | the app or driver that has it, or `unknown` |
| `holds` | `user`: what the owner wrote, received or did; `identity`: what tells this phone or its SIM from others; `setting`: what the owner chose, or the app set; `factory`; `state`: what the phone notes for itself; `unknown` |
| `seen` | `observed` when a run reads or writes it, else `inferred` |
| `readers`, `writers` | the functions that ask for it; deleting it counts as writing |
| `evidence` | what is known of it. "Observed: choosing a language writes it" was seen in the emulator |

Items below 700 have fixed numbers. The others belong to the apps: each app has a
group, and says at the start how many items it has and their sizes (user
`0x08000b0a`, 15 groups). The groups follow each other from item 700 on, so an
app's code for an item, the group in the high halfword and its number in the low
one, becomes the item 700 + the items of all groups before + its number (user
`0x08000c4e`). The last is 0xdb1. A phone whose firmware has other groups has other
numbers for the same things.

| Items | Owner |
|---|---|
| 0x2bc-0x2cb | the app that all others use |
| 0x2cc-0x2d3 | input method |
| 0x2d4-0x2d5 | the bank app |
| 0x2d6-0x4eb | messages |
| 0x4ec-0x514 | radio |
| 0x515-0x51e | calls |
| 0x51f-0xd16 | contacts |
| 0xd17-0xd30 | engineering menu |
| 0xd31-0xd47 | alarms and reminders |
| 0xd48-0xd49 | file manager |
| 0xd4a-0xd53 | games |
| 0xd54-0xdb1 | settings, the profiles among them |

`tools/nv_items.py write` finds the functions: it goes through the firmware for
the calls that take an item. Where the number isn't a constant, `COMPUTED` in it
says which items a function can mean, and why. Two functions can ask for any item
and own none: a diagnostic packet (kern `0x040034a6`) and the AT command +SNVM
(user `0x0823011a`, from item 600 on). An item is `unknown` when only those, and
what copies the whole fixed NV, can get at it; `tools/nv_items.py counts` says how
many there are.

### Reading and writing it

`nvstore.py` parses all four areas and writes them back, byte for byte:

    storage = nvstore.Storage(flash)            # the 4 MB
    storage.running.read(0xdab)                 # the bytes of an item
    storage.running.write(0xdab, data)          # as the phone does it
    storage.fixed.items(), storage.product["stations"], storage.parameters["settings_size"]
    flash = storage.to_flash()
    nvstore.row(0xdab)                          # the catalogue's row
    nvstore.user_items()                        # every item that holds what is the owner's

[RECORDS.md](RECORDS.md) says what is in the records of the owner's items and the settings;
`records.py` reads and writes them.

`tools/nv_items.py` has `made_up(flash)`, a phone with nothing of its owner: its
running NV is new and empty, and its identities are made up. It starts as a new
phone does. `home(flash)` is the same one on its home screen, and `DONE` has keys
that make it write contacts, messages, reminders and settings, to find out what
an item holds without looking at anyone's.

`make storage`, a part of `make test`, checks it all against your dump. It prints
numbers of items, counts and whether bytes are the same, never what an item holds.
