# From reset to the first task (SC6531E boot sequence)

How the Nokia 105 (TA-1423, UNISOC / Spreadtrum SC6531E) gets from the boot
ROM's first instruction to the first task of its MOCOR / ThreadX kernel. Every
function named here has a row in [`symbols/`](../symbols/README.md)
with what it does, its signature and the evidence.

**Observed** means that `tools/boot.py` shows it: the emulator runs the phone's
own boot ROM and flash, and the tool prints when each step first runs, what it
was given and returned (`--calls`) and the memory map on the way (`--map`).
**Inferred** means read in the code only. What the real hardware puts in the
registers read here is the emulator's model (docs/HARDWARE.md); the *cases* of
the tool change it, one thing at a time:

| Run | What is different | Where it goes (observed) |
|---|---|---|
| `tools/boot.py` | nothing | the first task, after 1.78 s |
| `strap` | bit 1 of `0x205000e0` is clear | USB download of the boot ROM, then of the first stage |
| `key` | the key of index 0 is held | the same |
| `blank` | no boot header in the flash | USB download of the boot ROM, then the first task |
| `uart` | a computer answers on the first UART | boot ROM, UART download |
| `vector` | bit 2 of `0x205000e0` is set | where `0x20500164` says, at once; the case sends it to the flash |
| `sram` | a restart image is in internal SRAM | the image, then the first task |
| `secure` | the secure-boot fuses hold this flash's hash | the first task, both checks passed |
| `tampered` | they hold another hash | a loop at `bootrom:0x00001c36` |
| `maker-6`, `maker-13` | the PSRAM names its maker, 6 or 0xd | the first task, at the same block |
| `late-key` | the key goes down after the boot ROM | USB download of the first stage |
| `request` | the PMIC holds a request for download mode | the same |

A block is a stretch of code without a jump; 4,000 make one emulated
millisecond. In the normal run (observed):

| Block | Address | Step |
|---|---|---|
| 1 | `bootrom:0x00000000` | reset |
| 13,943 | `bootrom:0x40000014` | the boot ROM leaves |
| 13,944 | `0x00000000` | first stage |
| 116,984 | `boot1:0x40008c84` | the first stage leaves |
| 116,985 | `0x00010400` | firmware |
| 527,546 | `iram:0x400001a0` | the kernel is unpacked |
| 537,490 | `0x04003050` | drivers and services |
| 986,595 | `0x00014458` | paging is set up |
| 3,727,753 | `0x0001847c` | the first page is brought in |
| 6,783,082 | `0x0400420c` | the protocols' threads are created |
| 6,835,410 | `0x00016450` | the first task runs |

## Boot ROM

`bootrom:0x00000020` sets the stack, copies 0x20 bytes of code to internal SRAM
(it has to run elsewhere when the ROM goes away) and starts the C library, which
calls main, `bootrom:0x00001e32`. Main decides in this order (observed):

1. **A vector.** With bit 2 of `0x205000e0` set, it jumps to the address in
   `0x20500164` before it has set up anything (`bootrom:0x000020c8`,
   `bootrom:0x40000004`; `vector`).
2. **Hardware.** Pins, clocks, both UARTs at 115,200 baud, the keypad and the
   flash controller (`bootrom:0x000022e8`), then fuse block 15 to `0x8b00037c`
   (`bootrom:0x00002314`).
3. **Secure boot?** `bootrom:0x00002112` reads the fuses. It is on if bits 0 and
   1 of block 2 are set and bit 31 of each of blocks 9 to 13, which hold a
   SHA-1; a read that fails counts as on (inferred). This phone's are clear.
   With secure boot there is no download from the ROM: it goes to step 5.
4. **Download?** `bootrom:0x00001e0c` asks the UARTs first. `bootrom:0x00001cd2`
   sends 0x55 to both every 20 ticks of the 32 kHz counter `0x81003004`, and
   gives them 80 ticks (2.4 ms) to answer 0x7e three times (`uart`). Then
   `bootrom:0x00002080` takes the USB download if any of these holds: bit 1 of
   `0x205000e0` is clear (`strap`), the key of index 0 is down after 20 ticks
   (`key`), or there is neither a restart image nor a boot header (`blank`).
5. **Leave**, `bootrom:0x00001c16`. Without secure boot, a restart image at
   `0x40002000` is called first: a header with the word 0xff525354, and code
   whose SHA-1 the header holds (`bootrom:0x00001be0`; `sram`). The firmware
   puts one there itself, segment iram2. With secure boot, the SHA-1 of the
   first stage has to be the one in the fuses (`bootrom:0x00002160`; `secure`),
   or the ROM stays in a loop (`tampered`). Then `bootrom:0x40000014` writes 0
   to `0x205000e0`, which puts the flash at address 0, and calls address 0.

The ROM keeps a word at `bootrom:0x40000000` of what it did (inferred, from the
calls of `bootrom:0x000020d8`): bit 0 vector, 1 USB download, 2 no USB host, 3
UART download, 14 leaving, 15 hash right, 16 hash wrong, 17 hardware set up,
18 fuses not read, 19 restart image called.

### Download mode

Both downloads speak one protocol. The host sends 0x7e; the phone answers with
its version. A frame lies between two 0x7e; its first halfword, big-endian, is
the command, its last the CRC-16 (`bootrom:0x00001ba4`). The run gets as far as
waiting for the host; the commands are inferred:

| Command | UART | USB | What it does |
|---|---|---|---|
| 0 | `bootrom:0x00001e9c` | `bootrom:0x00001780` | connect |
| 1 | `bootrom:0x00001ec6` | `bootrom:0x000017aa` | address and size of what comes |
| 2 | `bootrom:0x00001f06` | `bootrom:0x000017ea` | data |
| 3 | `bootrom:0x00001f36` | `bootrom:0x00001850` | end: 0x80 if all of it came, else 0x8b |
| 4 | `bootrom:0x00001f50` | `bootrom:0x0000186a` | run it |
| 5 | `bootrom:0x00001ebc` | `bootrom:0x000017a0` | write a word to any address |

`bootrom:0x00001d60` serves them for the UART and `bootrom:0x00001658` for USB.
Nothing checks what is loaded (inferred). The UART download first finds the
host's baud rate (`bootrom:0x00002448`). The USB one, `bootrom:0x000016ec`,
gives up after 16,000 ticks (0.49 s) without a byte, and the boot goes on
(`strap`, `key`, `blank`).

## First stage

It is the start of the flash, up to 0xd0bc, and runs in place. `0x00004730`
(observed, in this order):

1. resets the ADI, the bus to the PMIC (`0x00003574`),
2. sets the CPU's clock source and dividers and starts the PSRAM (`0x00003554`),
3. loads the rest of itself by the table at `0x00004ccc`: six pieces are copied
   or unpacked, three ranges cleared (`0x000007f0`; docs/FLASH.md, "What loads
   at boot"),
4. starts the C library and main, `0x000014c4`.

Main turns the MMU on with every address mapped to itself (`boot1:0x400088ac`),
sets up the keypad, the PMIC and the flash (`boot1:0x40008bb4`: ID, status
registers, fast reads, size) and prints the flash's ID on the second UART. Then
it has its own reasons for download mode:

- `0x00000988`: the PMIC's `0x82001568` holds 0x15 in its low 5 bits, a request
  that the firmware left before a restart (`request`); bit 1 of `0x205000e0` is
  clear; or the key of index 0 is down after 20 ticks (`late-key`). It goes to
  the USB download at `boot1:0x40000a80`.
- `boot1:0x400003a0`: a host on a UART, as in the ROM. It goes to
  `boot1:0x40000470` (inferred: no run has a host this late).

The commands are the ROM's (tables at `boot1:0x40000d38` and
`boot1:0x40000d50`), with one more check: with secure boot, what was loaded
needs a good signature (`0x00001378`, inferred). Here a USB download without a
host is the end: after another 16,000 ticks main stays at `0x00001528`
(`strap`, `key`, `late-key`, `request`).

**Hand-over** (observed): `0x000013b4` copies the signature block from
`0x00010200` to internal SRAM. With secure boot, `boot1:0x04231478` opens the
RSA signature and compares its SHA-1 with that of the firmware from `0x00010400`
on, 5.7 million blocks of work (`secure`); a wrong one ends in a loop at
`0x00001410` ([PATCHING.md](PATCHING.md#what-the-start-checks)). It then resets the flash, turns the MMU and the caches off
(`0x000049d4`) and `boot1:0x40008c84` jumps to `0x00010400`.

## Firmware, up to the kernel

`0x00010400` is the vector table. Its first jump goes to `0x00026df0`, which
(observed, in this order):

1. compares bits 8 to 15 of `0x8b000228` with the running mark 0x1f. The same
   value there means the firmware was started without a reset, and it stops at
   the assertion `0x000120f0` (inferred),
2. resets the ADI again (`0x00010b1a`) and takes the flash's size from the boot
   header (`0x00010938`),
3. sets the clocks and the instruction cache (`0x0001136c`),
4. gives each CPU mode a stack (`0x00026cb4`),
5. looks for why the last run ended (`0x0001137c`; below),
6. loads its data by the table at `0x0002d748` (`0x0001094c`; docs/HARDWARE.md,
   "CPU and memory"),
7. starts the C library (`0x00025110`) and main, `0x0001adfc`.

Main is three calls (observed): `0x0001ed1c` for the hardware, the kernel's
unpacking, the kernel.

`0x0001ed1c` turns the MMU on with a map of its own that again maps every
address to itself (`0x0001454c`), identifies the flash (`0x040c4152`) and the
chip (`0x00010bb2`), sets up clocks, pins and GPIO lines (`0x00010e88`) and
starts the LZMA engine (`0x00022850`).

`iram:0x400001a0` finds stream 0 in the flash (`0x00022956`), 441,185 bytes at
`0x0030e108`, and has the engine decode it to 771,604 bytes at `0x04000000`
(`0x00022a38`). It runs from internal SRAM. That size is a constant in it: more ends in an
assertion at `iram:0x400001d0`.

### Why the last run ended

The PMIC keeps registers over a restart. `0x0001137c` tests them in this order
and writes a code to the low 5 bits of `0x82001568`; `0x040041b4` later takes it
as the start mode. In the normal run all are 0 and nothing is written
(observed); what each means is inferred:

| Test | Code |
|---|---|
| bit 11 of `0x82001574` | 0x13 |
| `0x8200156c` is 0 and `0x82001568` still holds the running mark | 0xc |
| bit 12 of `0x82001574` | 0x14 |

With a flag in memory set, 0x15 is written instead, which the next first stage
takes for the request for download mode (`0x00011350`, inferred).

The second is a restart by the PMIC's watchdog: the emulator's, which clears
`0x8200156c` alone and keeps the RAM, gives the code 0xc, and the phone starts
again without the power key (observed; `--force 10000:0x8200135c=0` in the live
window). That the chip itself clears that word is inferred from the test.

## Memory map

`tools/boot.py --map` prints it (observed). Before paging, both maps are 4,096
sections of 1 MB that map every address to itself; only the caching differs. The
first stage's, at `0x043fc000`, caches the PSRAM; the firmware's, at
`0x043c0000`, everything up to 0x200fffff.

`0x00014458` replaces it with the map the phone keeps. It is made of two tables,
the regions at `0x00028ab4` and the ranges of registers at `0x042f9e08`, with the
attributes at `0x042f8be4`:

| Addresses | What | Mapped as |
|---|---|---|
| `0x00000000`, 4 MB | flash | sections, read-only |
| `0x04000000`, 3 MB | PSRAM: kernel and data | sections, cached |
| `0x04300000`, 704 KB | PSRAM: data | 4 KB pages, cached |
| `0x043b0000`, 320 KB | PSRAM: page frames and tables | 4 KB pages, writes buffered |
| `0x08000000`, 5 MB | code and constants (user) | 1 KB pages, read-only, on demand |
| `0x08500000`, 4 MB | resources (rsrc) | 4 KB pages, read-only, on demand |
| `0x10000000`, 2 MB | flash, its second window | sections, not cached |
| 0x20000000, 16 MB | registers | the same |
| 0x30000000, 512 MB | shared with the DSP; internal SRAM is in it | the same |
| 0x50000000, 64 MB | registers | the same |
| 0x60000000, 256 MB | registers | the same |
| 0x80000000, 512 MB | registers | the same |
| 0xfff00000, 1 MB | | the same |

Everything else faults. The first task finds this map, with 106 pages of 1 KB
and 3 of 4 KB in it.

## Paging

user and rsrc stay in the flash as LZMA streams, one for each 4 KB
(docs/FLASH.md). They have 212 frames of 1 KB from `0x043cb000` on, and 16 of
4 KB from `0x043b0000` on.

**Set-up** (observed). `0x000142b4` fills the map. For the two paged regions
`0x000186b0` makes a record for each frame (`0x0001874c`), gives them
second-level tables without a page (`0x00013ec0`) and reads where the streams
start (`0x00018240`). `0x00014770` sets `0x0001865c` as the handler for both
kinds of abort.

**A fault** (observed; the first is at `0x081eec0e`, block 3,999,753, and takes
176 blocks):

1. The CPU goes through `0x00010400`'s table to `0x00027070`, for an
   instruction, or `0x00027168`, for data. `0x00013fe8` takes the address from
   lr. `0x00013ffc` acts only if the fault status says that a page is missing or
   not to be written (its low three bits are 7).
2. `0x0001847c` finds the region; an address in none stops the phone (inferred).
3. Half the frames are in a ring, mapped. The other half are kept: not mapped,
   but still holding their page. The ring's oldest frame goes to the kept ones
   and is unmapped (`0x000140bc`).
4. `0x00018118` looks the wanted page up among the kept frames, by a hash of 512
   slots. If it is there, only the map changes. Else the oldest kept frame is
   taken.
5. For that one, `0x00014024` maps the page writable, `0x00018848` finds its
   stream and `0x00020eac` starts the LZMA engine and waits. For a 1 KB page the
   engine decodes the 4 KB stream and gives out the quarter at the offset in
   `0x20e00024`, with a window at `iram:0x400002f0`.
6. The page is mapped read-only, and the instruction runs again.

So a page that leaves is never written back, and a second fault for it is cheap
as long as its frame is kept: second-chance replacement.

## Hand-over to the kernel

`0x0001a630` jumps to the kernel at `0x040000c4` (observed). It sets the stacks
again, clears the kernel's lists (`0x04009d88`), calls the application's set-up
`0x040032f4` with the first free address, and goes to the scheduler,
`0x04081168`. That never returns: it starts the ready thread of the highest
priority in `0x040313f0`. The first is hisr0, which handles interrupts outside
their handlers: its function `0x00016450` runs at block 6,835,410 and waits. The
kernel's objects are in docs/HARDWARE.md, "ThreadX".

The set-up runs before the scheduler, so nothing in it can wait for another
thread; it creates 44 of them. `0x040032f4` (observed, in this order):

1. the debug UART (`0x0402629a`), and why the phone is on (`0x04002f82`): 1 the
   power key, 2 bit 4 of the PMIC's `0x820011b4`, 3 a charger, 0 nothing. The
   run holds the power key: 1
2. the OS layer above the kernel, with the memory pools (`0x00018fc6`)
3. all drivers and services (`0x04003050`; below)
4. the start mode, from `0x82001568` (`0x040041b4`)
5. the threads of the protocols and applications (`0x0400420c`)
6. the running mark 0x1f1f to the PMIC and to `0x8b000228` (`0x0001111e`)

### Drivers and services

`0x04003050` in the normal run (observed: the order and that each runs; the
ledger has the evidence for each). What a driver does further down is its own
module's matter, not the boot path's.

| Block | What |
|---|---|
| 537,491 | the phase (`0x040041a2`), a header for a debugger (`0x0400439c`) |
| 538,115 | `0x0001ed34`: interrupts and their threads (`0x00011458`), supplies (`0x0001f2b0`, `0x0001f5d2`, `0x0001f3fa`, `0x04015558`), analog bits (`0x0001f922`), clocks (`0x000158c0`), RTC (`0x00016d5c`), timer 0 (`0x000174fa`, `0x00017622`), DMA (`0x00015b50`), paging (`0x00014458`), external interrupts (`0x00020a9a`) |
| 1,121,171 | tables and handlers (`0x0402704c`, `0x04003ff8`), the flash's partitions (`0x0402c008`) |
| 1,121,517 | the NV store (`0x04032966`), 2.4 million blocks, a third of the boot |
| 3,495,386 | from NV: diagnostic settings (`0x0400c5d4`), production settings (`0x04025ea4`), the ADC's calibration (`0x040158a0`) |
| 3,736,238 | a calibration tool on the UART (`0x04026346`), the start mode's say in why the phone is on (`0x04002fb6`), the UART's wake-up (`0x00020810`), what is on the USB lines (`0x0001be56`), a calibration tool on USB (`0x040263cc`, 300 ms) |
| 4,936,683 | whether a fault restarts the phone (`0x0001ad54`), the serial ports (`0x04005c7e`), internal SRAM's allocator (`0x04004770`) |
| 4,937,785 | is the power key still down (`0x0001f0ea`)? If not, and there is no charger, the phone switches off (`0x00010df6`, inferred) |
| 4,944,234 | `0x0001ed80`: GPIO interrupts, USB, the cipher block, clock changes, the charger |
| 5,048,265 | the image thread (`0x0801398e`), the LCD (`0x04001724`), the image library (`0x0800bf26`) |
| 5,059,886 | battery, serial and other devices (`0x040159dc`), the check of the identity's copies, for secure boot only (`0x0800ae2c`), the DSP's code, for NAND flash only (`0x04002eda`) |
| 5,484,642 | the calibration of the FM tuner (`0x04019312`), the driver of the DSP (`0x04015a7c`), audio (`0x0800aa52`) |
| 6,741,769 | the timer for idle pages (`0x04025c24`), eight service threads (`0x04016af8`), the file system's tables (`0x081a3422`) |
| 6,778,420 | versions and dates (`0x04002dee`, `0x040325b0`, `0x04025e94`), the NV data's version, which has to be the firmware's (`0x0402d4dc`, `0x0402d4ea`), image formats (`0x0800bd0a`, `0x0800be8e`), the LCD's watch thread (`0x08184cf4`) |

## What is still inferred

- Everything a download does once a host talks: no run has one.
- What the hardware shows at reset. Bits 1 and 2 of `0x205000e0`, the fuses and
  the PMIC's registers are as the emulator sets them. Who sets bit 2 and
  `0x20500164` is unknown.
- The meaning of the bits in `0x82001574`, and of the codes 0x13 and 0x14.
- Which maker the phone's PSRAM has. The first stage has timings for two, 6 and 0xd
  (`0x00004b40`), and nothing in the firmware says which it is. The emulated chip gives 0,
  for which `0x00002e70` finds none, so the stage takes the first words of the flash for
  timings (docs/HARDWARE.md, "PSRAM controller").
- The ends of failures: no run has a kernel that doesn't
  unpack or an address in no region.
- The start modes other than 0 and the reasons to be on other than the power key.
