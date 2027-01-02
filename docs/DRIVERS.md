# The SC6531E driver layer

Which code of the Nokia 105 (TA-1423, MOCOR / SC6531E) firmware runs the
hardware, how an interrupt gets to it, and
what it writes into the log. The ledger (`symbols/README.md`) has a row for each
function, with its signature, what it does and what shows that; this page is
the way in. The registers are in [HARDWARE.md](HARDWARE.md).

A driver here is the code of the main program that reads or writes hardware
registers, and what the rest of the firmware calls to get to it. Each has a
module in the ledger. The six tasks that belong to a driver are in the module
`tasks` with the others ([MESSAGES.md](MESSAGES.md)); `TASKS` in
`tools/drivers.py` says whose they are. Left out:

- layer 1 of GSM, which the DSP's thread starts (`0x0402cd44`). It writes
  commands into the memory shared with the DSP and touches no register. Its log
  IDs are in the catalogue below, without a name.
- the rows of the `flash` module that have no name: the copies of the phone's
  identity and the NV items they are compared with. They use the flash driver.
- what is built on a driver and reaches the hardware through it: the SIM's
  protocol with the card, the parser of JPEG headers, the FM and audio commands
  of the applications.
- the calibration tool that a computer reaches over USB (its functions are in
  the tables at `0x040271c0` and `0x0409a6bc`).
- the boot ROM and the first boot stage, which have drivers of their own
  ([BOOT.md](BOOT.md)).

L3 in a driver's row means that a run executed it and showed what the row says:
registers it writes or reads, what it returns, or what it calls. L2 is read from
the code. `tools/drivers.py` is the run:

    .venv/bin/python -I tools/drivers.py sim --module sim   # what the SIM's driver does in a run
    .venv/bin/python -I tools/drivers.py --lines            # which run calls which handler

It follows the functions of these modules in a scenario of `tests/regress.py`,
an extra run of `tools/coverage.py` or one of its own cases. A case plays a
device that the emulator doesn't model: it sets the registers that the handler
looks at, raises the line, and lets the firmware's own code do the rest. In `eic`, `gpio`
and `timers` the models raise lines 0, 6, 9 and 10, and the case only has the firmware
use inputs, pins and timers that it doesn't use by itself; in `sim`, `sim-retry` and `sim-dma` it only puts
a test card in. `dma` has it send through the second serial port, the panel's bus and the
USB, and turn a picture; `uart` and `assertion` have the phone open its serial ports on the UARTs, and
play the computer behind them; `usb` and `usb-disk` plug the simulated computer in
([HARDWARE.md](HARDWARE.md), "USB") and have it talk to the phone. So a
case shows what the firmware does with those values. That the real device gives
the same ones is inferred.

## Interrupts

Observed, from the tables in RAM and the code around them.

An IRQ comes to `0x00011464`, which reads the interrupt controller's masked
status (`0x0001666e`) and looks for the first line in the table at `0x042f90f0`:
58 records of 24 bytes, each with a line, a bank, a bit, a handler, a callback
and a default. It calls one handler for each interrupt. A handler that returns
0xe05a05a5 asks for its **deferred part**: the table at `0x0430c618` has 20
bytes for each record, with the function, its argument, its priority, the next
one in the list and how often it is to run. One of three threads, `0x00016450`,
`0x0001647a` and `0x000164a8`, one for each priority, runs it. The **callback**
is how the driver tells the layer above (`0x0001154c`).

A FIQ comes to `0x00011572`, with a table of the same shape at `0x042f9660`,
and has no deferred part.

A line nobody has registered gets the default, `0x00016618`, or `0x00016664`
for a FIQ. It turns the line off, so it comes once.

`0x0001150e` registers a handler, `0x00011518` one with a deferred part,
`0x000115cc` one for a FIQ; `0x0001155a` and `0x000115e4` turn a line on.

| Line | Handler | Deferred part | Callback | Run |
|---|---|---|---|---|
| 0 | `0x0403e456`, lines of the EIC `0x8a001080` | | | `eic` |
| 4, 6, 9 | `0x00017484`, timers 0, 2 and 5 | | | `tour`, `timers` |
| 10 | `0x000160b6`, GPIO | `0x00015cfc` | `0x0403be68`, keys | `gpio` |
| 11 | `0x0403e444`, lines of the EICs `0x8a001000`, `0x8a0010a0` and `0x8a0010c0` | | | `headset` |
| 12 | `0x0001ef54`, keypad | `0x0001ef3a` | `0x0403be68`, keys | `tour` |
| 16 | `0x04067040`, the ramp of the audio output | `0x04066ffc` | | `day` |
| 17 | `0x04006f46`, SIM | `0x04006eb8` | `0x080c86a8` | `sim`, `sim-retry`, `sim-dma` |
| 18, 19 | `0x0402a34a`, `0x0402a35e`, the UARTs | `0x0402a2b8` | | `uart`, `assertion` |
| 21 | `0x04009884` while the DSP starts, then `0x0404a8a8` | | | `tour` |
| 22 | `0x04021fe8`, LCD controller | `0x04021f5c` | | `tour` |
| 23 | `0x0002191e`, ciphering block | `0x000218dc` | | `gea` |
| 31 | `0x0001d55c`, DMA | `0x0001d5f2` | | `day`, `dma`, `sim-dma`, `uart` |
| 37 | `0x04008928`, USB | | | `usb`, `usb-disk` |
| 38 | `0x040677e4`, JPEG and image conversion | `0x040676e0` | | `tour` |
| 40 | `0x04080b8a`, card slot | `0x04080c62` | | `tour`, `sdio` |
| 44 | `0x04017540`, FM tuner | | | `app radio` |
| 45 | `0x000227f8`, LZMA | | | `lzma` |
| 66 | `0x00016cbe`, RTC | `0x00016c7e` | `0x04025d06` | `tour` |
| 69 | `0x0403e4b0`, lines of the PMIC's EIC | | | `tour` |
| FIQ 5 | `0x000174be`, timer 1 | | | `timers` |
| FIQ 21 | `0x04009934`, a word from the DSP | | | `dsp`, `dsp-assert` |
| FIQ 24 | `0x00022c48`, alarm of the ms counter | | | `alarm`, `hang` |
| FIQ 27 | `0x0001ae1c`, bus monitor | | | `bus-monitor`, `dsp-place` |
| any other | `0x00016618`, `0x00016664` | | | `unhandled` |

Lines 66 and 69 are the RTC and the EIC of the PMIC, which share line 36.
Lines 18 and 19 are registered only when a UART is opened, and the phone's
serial ports are the USB's unless `--serial-ports` says otherwise ([HARDWARE.md](HARDWARE.md), "UARTs"). Line 44 is registered
while the radio is on. FIQ 27 is registered at the end of what the DSP's
thread does first, to watch a word of the shared memory (`0x0402cd44`,
[DSP.md](DSP.md)). The cases `uart` and `eic` open the UARTs. The firmware registers all the others itself, by the
time the home screen is there.

What the runs showed about lines that this firmware has a handler for and
doesn't use:

- **Line 0** is turned on, but none of its inputs is. They would wake the chip for
  a UART, and the only code that opens one says no to that ([HARDWARE.md](HARDWARE.md),
  "Digital EIC").
- **FIQ 5** is registered with timer 1 and never turned on.
- **Line 9** is turned on, but nothing starts timer 5 ([HARDWARE.md](HARDWARE.md),
  "Timers").
- **Line 10** is turned on, but nothing lets a pin interrupt
  ([HARDWARE.md](HARDWARE.md), "GPIO and lights").
- **Line 23** is never turned on: nothing calls the ciphering driver but
  `0x0002192a`, which sets it up.
- **Line 45** is turned on, but none of the decompressor's interrupts is: it is
  waited for in a loop ([HARDWARE.md](HARDWARE.md), "Peripherals"). `0x00022770` keeps a function at `0x04360474` for the line, but the handler
  takes it from `0x04360494` and raises an assertion when none is there. So the
  line would stop the phone.

## The drivers

What opens each driver, what the layers above use most, and where it keeps its
state. All entry points are in `symbols/<module>.csv`.

| Module | What | Entry points | State |
|---|---|---|---|
| `adc` | converter in the PMIC | `0x000179b2` opens, `0x00017a64` reads | `0x042fbf44`, calibration |
| `adi` | bus to the PMIC | `0x00015272` reads, `0x000152f2` writes | |
| `audio` | codec, voice-band unit, amplifier | `0x040670fa` steps through the power-up, `0x04065664` opens PCM | `0x04390f80`, `0x04360094`, `0x0438bc4c` |
| `battery` | charger and level | `0x0001bc02` opens, `0x0001be5e` gives the status | `0x0432d244`, currents and voltages |
| `busmon` | watches an address | `0x0001552c` starts, `0x00015524` stops | |
| `clock` | clock tree, as objects with a name; the speed of the bus | `0x00015692` finds a clock, `0x0001e62e` asks for a bus speed | `0x0002acd4` sources, `0x0002ba44` clocks |
| `dma` | DMA channels, image rotator | `0x00015b50` opens, `0x00015b9e` starts a channel, `0x080848ee` turns a picture | `0x042f90b4`, whether one is busy; `0x0436f7c8`, the rotator's |
| `dsp` | shared memory, start, sleep | `0x040099f8` opens, `0x0402fa64` starts its program | `0x042f9e8c` |
| `efuse` | fuses | `0x000215c6` reads a block | |
| `eic` | debounced inputs | `0x0403e520` opens, `0x00020bba` takes an input | `0x0002d108`, `0x0430a060` |
| `flash` | SPI flash | `0x040c4e20` opens, `0x040c3834` reads, `0x040c3b4e` programs, `0x040c3fd2` erases | `0x042fc2d0`, the ranges |
| `fm` | FM tuner | `0x0401731c` opens, `0x0401743a` plays a channel | `0x042fb7f8`, `0x042fb908` |
| `gea` | ciphering for GPRS | `0x0002192a` opens; no user | `0x043027d0` |
| `gpio` | pins | `0x00015de8` opens, `0x0001619a` takes an input, `0x040007b8` sets an output | `0x0430c2b8` |
| `i2c` | I2C bus; the phone doesn't use it | `0x000219d8` opens, `0x00021ae8` reads | `0x0002d27c`, `0x0002d2dc` |
| `irq` | interrupt controller and its threads | above | above |
| `jpeg` | JPEG and image conversion | `0x0407a00c` starts a picture, `0x04058f38` opens the converter | |
| `keypad` | key matrix | `0x0001efd8` opens | `0x042fc0a4` |
| `lcd` | panel and LCD controller | `0x04001724` opens, `0x04001c80` refreshes | `0x0432b734`, `0x0415fb00` |
| `lights` | backlights and torch | `0x00015458` opens, `0x000153be` sets one | `0x042f9d78` |
| `lzma` | decompressor | `0x00022a38` decodes | `0x04360494` |
| `pmic` | supplies | `0x0001f264` opens, `0x0001f4fe` gives a voltage | `0x0002cc58`, `0x043028dc` |
| `power` | sleep and switching off | `0x0001fb20` sleeps, `0x0400425e` switches off | `0x042fc0dc`, who needs a clock |
| `pwm` | PWM output; no run uses it | `0x000221c0` | |
| `rtc` | clock and alarm | `0x00016d5c` opens, `0x04004e26` gives the date, `0x04004e88` the time, `0x04004ff4` sets the alarm | |
| `sdio` | card slot, which this phone doesn't have | `0x0827ceaa` opens, `0x0827d094` sends a command, `0x080ec154` starts a card | `0x04395288`, `0x043979e0`, `0x04390b60` |
| `sim` | SIM slots | `0x080c87f2` opens, `0x080c8bbe` and `0x080c689e` start a card, `0x080c8ca6` sends a command | `0x042f9c80` |
| `spi` | SPI, for the panel | `0x04065a42` opens, `0x04065ab6` sends | |
| `timer` | timers, ms counter, watchdog | `0x000174fa` opens, `0x00020168` starts one, `0x00022c96` sets the alarm | `0x042f9ca8`, `0x042fc12c` |
| `uart` | UARTs, serial ports, AT and log channels | `0x000203f6` opens a UART, `0x04005c7e` the ports | `0x042f9bd4` |
| `usb` | USB serial port | `0x04009328` opens | `0x042f9cb0` |

Many functions are only reached through a table: a panel, a flash chip, an SPI
port or a way to drive a light has one with its functions. The ledger has all of
them, also those of the hardware that this phone doesn't have:

- **six panels**, 0x7c bytes apart from `0x040a53e8` on, each with a name of its
  own. This phone's runs use the first, "YH7735+CTC", which is the one whose
  number the emulator gives.
- **five families of flash chips**, each with a function that knows its chips.
  The chip of the runs is of the third (`0x040c2136`).
- **two ways to an I2C bus**, a block and two pins moved by hand.
- **five ways to drive a light**, in the table at `0x04098b18`.

`0x0403777c` and the functions beside it are there for amplifiers, a headphone
and settings that this phone doesn't have, so some of them do nothing. The
ledger says which.

## From an application to the audio driver

Three layers lie between an application and the audio driver. Each has a module
in the ledger.

- **`sound`**, the audio service, runs in the caller's thread. An application
  makes a sound with a priority and a source: a file, memory, a recording, a
  call, the radio (`0x04014660`). `0x04013aa0` decides whether it plays at once,
  beside what plays, or not at all. Of 50 sounds each is in one of four lists
  (`0x0403768c`): those that play, those that give way to any other, suspended
  ones, and a list that nothing is put on. A list that is interrupted is kept
  and comes back later (`0x04037394`, `0x040373ce`). A route is chosen for each (`0x04013cc0`): the headset, the
  loudspeaker or both. The service also counts how long somebody listens
  loudly with a headset, and lowers the volume after 20 hours (`0x04037562`).
- **`player`** is what T_AUDIO does for it. The driver's functions of the first
  layer send T_AUDIO a signal, and it opens (`0x0403f7ea` for memory), starts
  (`0x0404003a`), pauses and stops a sound. A sound has a decoder with its own
  tasks, steps that work on the samples, and an output with a ring that the
  decoder fills. When the ring runs low, the decoder's tasks get a higher
  priority (`0x0403ff46`, `0x0404167a`).
- **the audio HAL** in the module `audio`, `0x0403e920` to `0x0403eeca`, counts
  the users of each stream (`0x0403ea62`) and calls the audio driver and the
  codec's through their tables, `0x040a61b0` and `0x0409a738`. AUDIO_HAL_TASK
  takes what the codec and the charger report.

An alarm in the scenario `day` goes through all of it (observed). [SOUND.md](SOUND.md) has each layer: the players, the
steps, the devices, and what else `audio` does.

## The log and the assertions

[driver-ids.csv](driver-ids.csv) lists them: the module, the function, the kind,
the ID and every place that raises it. `tools/driver_ids.py` finds the calls in
the code and follows the constants that a function hands over, so the file can be
made again from the dump. `--check RUN` compares it with what a run writes: in
the runs of `tools/drivers.py`'s cases, `tour`, `day`, `charge`, `power` and
`flat`, every entry came from a place the file has, with the ID it has there
(observed).

**The log** (observed) is a ring of 320 entries of 16 bytes, whose address is
at `0x042f9054`: a kind, the low half of the timer's count, two words and the
time in ms. A stored setting turns it on (`0x0400c648`); [HARDWARE.md](HARDWARE.md), "UARTs", says how to
turn it on for a run and get it out.

- `0x0400451a` writes kind 0x70 with two words of the caller's. Drivers put
  an ID in one of them, mostly the first, and a value in the other.
- `0x0400446c` writes another kind with one value, `0x040044c6` with none.
- `0x04004714` notes which thread gets the CPU, `0x040046b4` that none does.

| Kind | Raised by | When |
|---|---|---|
| 0x30, 0x40 | `irq`, `0x00011464` | an IRQ starts, ends |
| 0x80, 0x90 | `irq`, `0x00011572` | a FIQ starts, ends |
| 0x50, 0x60 | `power`, `0x0001fb20` | the CPU stops, goes on |

The IDs of the drivers in kind 0x70. `*` is a value:

| Module | ID | When |
|---|---|---|
| `adi` | 0x15170004 *, 0x15170002 * | the bus to the PMIC didn't get free for a read, or the value didn't come, in 60 ms; an assertion follows |
| `adi` | 0x15170003 *, 0x15170005 * | the same before and after a write |
| `irq` | *, * | the two status words, at each IRQ |
| `irq` | 0xaa * | the PMIC's status word, at each IRQ |
| `irq` | 0x15170001 * | the same, when it was read, for line 36 |
| `irq` | 0xdead0000 0 | an interrupt whose line is gone |
| `irq` | 0xa5001230 to 0xa5001232, 0 to 3 | a thread for deferred parts, before it waits and around its work |
| `gpio` | 0xdeadbeef * | a pin interrupts |
| `rtc` | 0x15170004 * | an interrupt bit didn't clear in ten tries |
| `timer` | 0x90525000 *, 0x90525001 *, 0x90525002 *, 0x90525010 0xff | whether the time of a wait has passed; the last says no |
| `dsp` | 0x90525020 * to 0x90525022 * | the DSP is waited for, or the timer set, before a sleep |
| `dsp` | 0xdeadbee0 * to 0xdeadbee2 * | the DSP's thread starts |
| `dma` | 0x9090900 and a count, * | a transfer starts or ends; the count is how many run |
| `power` | 0x112233 1, 0x445566 2, 0x778899 3, 0xaabbcc 4 | the steps of a sleep: before and after the clocks go off, awake, and the clocks are back |
| `power` | * 0x1bc, * 0x22b, *, * | which devices need a clock, between the first two |
| `power` | 0xeaea0001 *, 0xeaea0002 * | a supply didn't come up, or go off, in time; an assertion follows |
| `flash` | 0x8096000 *, 0x8096001 * | before and after programming |
| `flash` | 0x8096003 *, 0x8096004 * | before and after erasing |
| `lcd` | 0x4c434443 0xd, 0x4c434443 0xa | a refresh starts, ends |
| `jpeg` | 0x20090506 * | what the picture thread is asked for |
| `audio` | * 0x7ea5a5a5 | the codec's power-up, and the end of each piece of sound; the first word says where: 0xbb030000, 0xaaaaffff, 0xaa000001, 0xaa800001, 0xaa000002, 0xaa800002, or a state |
| `uart` | 0x8888 *, 0x9999 *, 0xaaaa *, 0x66 *, * 0x13290e6 | the log's channel |
| `usb` | * 0x9c43b3, * 0x9c43b4 | the interrupt handler |
| `usb` | * 0x9c43f0, * 0x9c43f1 | what the handler sends to the USB's thread |
| `usb` | * 0x9c43bc to * 0x9c43be | what the thread got |

**Assertions.** A check that fails calls `0x000120f0`, which has no message, or
`0x00013b08`, with a message, a file and a line ("Assertions and faults" in
HARDWARE.md). The first has no number either: what tells one from another is
the address of the call, which the emulator reports. The file lists 860 such
calls in the drivers. Only two of the drivers' assertions have a text:

| Module | ID | When |
|---|---|---|
| `dsp` | dsp_operate.c:1577, "DSP Assert ID" and a number | the DSP failed a check of its own; the number is the DSP's (`dsp-assert`) |
| `busmon` | busmonitor_phy_v5.c:148 | something wrote to a watched address, and nobody asked for it to be told |
