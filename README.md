# nokia105-emu — Nokia 105 (TA-1423, SC6531E) Emulator

An emulator and reverse-engineering project for the **Nokia 105 (2022, TA-1423)**,
an HMD Global **Series 30+ (S30+)** feature phone built on the
**UNISOC / Spreadtrum SC6531E** SoC (ARM926EJ-S). It boots an unmodified
dump of the phone's 4 MB NOR flash from the boot ROM onward, through the
**MOCOR / ThreadX** kernel to the home screen, and the menus can be driven
by clicking the keys of the phone drawn around the screen, or from your
keyboard.

![Nokia 105 (TA-1423) emulator screenshots: boot logo, home screen, main menu, Messages and the Snake menu](docs/screenshots/banner.png)

The CPU is emulated with [Unicorn](https://www.unicorn-engine.org/); the
chip's peripherals are reimplemented in Python from what the firmware
expects of them: interrupt controller, timers, SPI flash, hardware LZMA,
LCD controller and panel, the JPEG decoder and colour converter, the image
rotator, the FM tuner, keypad, the two UARTs, the PMIC (RTC and alarm, ADC, charger, external interrupts, audio
codec, backlight LEDs), eFuse, GPIO, USB, the SD host controller, the DMA controller and
voice-band codec that play sound, and
what the DSP answers, up to the speech of a call.

**No firmware is included.** You need to dump your own phone; see
[docs/DUMPING.md](docs/DUMPING.md).

<p align="center"><img src="docs/screenshots/tour.gif" alt="Nokia 105 Series 30+ menus running in nokia105-emu" width="256"></p>

## Status

[![Emulation progress](https://rohit746.github.io/nokia105-emu/progress.svg)](https://rohit746.github.io/nokia105-emu/)

The [progress page](https://rohit746.github.io/nokia105-emu/) shows which of the
phone's registers and interrupts are emulated, and how far the reverse engineering is.

Works:
- Cold boot from the boot ROM: NOKIA logo, then the home screen in about
  7.5 s of emulated time.
- Home screen with the JPEG wallpaper, a clock that runs from your
  computer's local time, and status icons.
- Keypad input: main menu, Messages, Calendar, Snake and the other menus,
  Back and the red end key.
- Display sleep and wake, and headset plug/unplug.
- Battery and charger: plug the charger in (`p`) and the phone shows
  Charging and fills the battery icon, then "Battery full. Unplug charger
  from socket." when it is full (charging takes `--charge-minutes`, 10 by
  default, from empty). Unplugged early it says the battery isn't fully
  charged. Lower the battery with `-` to see Battery low, Low battery and
  finally Battery empty, when the phone switches itself off. Plugged into a
  phone that is off, the charger starts it in charging-only mode, as on the
  real phone. The battery level is kept with the saved phone.
- Switching off and on: hold the red key (Esc) to switch the phone off,
  and hold it again to switch it back on. It boots from its saved
  settings with the clock carried on; let go too soon and it switches off
  again, as the real phone does. A headless run ends when the phone
  switches off ("stop: powered off").
- Alarms: an alarm set in the Alarm app rings at its time with the alarm
  screen and tone, and Stop and Snooze work. Alarms are kept with the
  phone's settings, so they ring in later sessions too (while the
  emulator is running, like the real phone while it is on).
- Lights: the screen follows the phone's backlight, dimming with its
  Intensity setting and going dark when the backlight times out; the key
  labels light up with the keypad backlight; and the torch (Up twice on
  the home screen, or hold Up) glows on the top edge of the phone.
- Sound: ringtones, alerts, the start-up tune and keypad tones play through
  the speakers (via `ffplay`) and are saved to `out/audio.wav`. They follow
  the phone's own settings: a phone dumped in the Silent profile, as the
  TA-1423 used here was, stays quiet until you switch to General (Menu →
  Settings → Profiles → General → Activate), and keypad tones play only if
  their level (Settings → Tone settings → Keypad tones) is above zero.
- FM radio: the Radio app searches the band, finds stations, tunes and stops. The four
  stations are made up, at 89.1, 93.0, 98.5 and 105.3 MHz, and each plays a tone of its
  own. The headset's cord is the antenna (`h` or `--headset`): without it only the strongest
  comes in.
- The phone keeps its settings (profile, ringtone, keypad and ringing
  volume, alarms, contacts, messages): the live window keeps the phone's
  flash in `state/flash.bin` and boots from it next time. It saves a couple
  of seconds after each change and again when the window closes, whether by
  the close button, Cmd+Q or Ctrl+C in the terminal, so even a crash loses
  at most the last change. Booting a different dump doesn't overwrite the
  saved phone: the first save moves it to `state/flash.bin.from-XXXXXXXX`.
- A made-up SIM card, with `--sim-card`: the phone asks for its PIN (1234), shows and
  writes its phone book and messages, and has its small menu among the applications
  ([docs/SIM.md](docs/SIM.md)).
- A made-up GSM network, with `--cell`: the phone finds a cell, registers with that card, shows the signal's bars and
  the network's name, answers when it is called and moves on to a louder cell. The network exists only in the emulator
  ([docs/NETWORK.md](docs/NETWORK.md)).
- Short messages on that network, both ways: long ones in parts, delivery reports, and codes such as `*100#`. Send the
  phone one from the live window (`m`) or with `--sms`, and see there what it sent
  ([docs/NETWORK.md](docs/NETWORK.md#short-messages)).
- Calls over that network: dial any number, or have somebody call with `i` or `--ring`. The other party says what `--voice`
  gives it and the phone's microphone hears what `--microphone` does, a WAV file or a tone; `out/audio.wav` and
  `out/heard.wav` have what each side heard ([docs/NETWORK.md](docs/NETWORK.md#a-call)).
- USB: with `--computer` a small simulated computer is plugged in, which finds the
  phone's two serial ports. It isn't a connection to your own computer.
- A console: the phone takes AT commands and diagnostic packets on its two UARTs, and after an
  assertion shows its own debug menu there ([Talking to the phone](#talking-to-the-phone)).
- A live window that runs at the phone's real speed, menus open
  instantly. It shows the screen in a drawing of the phone whose keys you
  can click.
- A fast start: the window runs the boot ahead of real time, skipping the
  phone's waits but playing the start-up tune at its own pace, and then
  sets the phone's clock back to the real time. The home screen appears
  about 2 s after launch (3 s with the start-up tune) instead of the
  phone's own 7.5 s; switching on and charging mode start as fast.
  `--slow-boot` shows the boot at the phone's pace.
- A view of the phone's ThreadX kernel at any time: press `t` for every
  task and its state, the queues, timers and memory pools.
- Hangs that explain themselves: an assertion, a CPU fault or an endless
  wait for hardware is reported with the task and the calls that led there.
- Headless runs several times faster than real time (boot to the home
  screen in under 2 s).

Doesn't work (yet):
- A call can't be put on hold, and there is one at a time.
- The DSP's program doesn't run; `dsp.py` answers in its place. Without `--cell` there is no cell to find: "No service" with `--sim-card`, else "No SIM card".
- No camera.
- No vibration. The codec makes a low tone for it, whose strength isn't known;
  the log only says when it is on.
- Only tested with firmware `MOCOR_20C_6531E_W23.19.4` from a TA-1423.
  Other SC6531E phones will need changes.

## Quick start

Requirements: Python 3 with Tk for the live window (Homebrew:
`brew install python-tk`), a C compiler, and `ffplay` from ffmpeg for sound
(`brew install ffmpeg`; without it sound only goes to `out/audio.wav`).
Developed on macOS with Python 3.14. On Linux the headless emulator passes
`make test` with the same screens and sound, sample for sample; the live
window hasn't been tried there.

```sh
git clone https://github.com/rohit746/nokia105-emu
cd nokia105-emu
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
make                          # builds the native helper libraries
mkdir dump                    # put flash.bin and bootrom.bin here
./run.sh                      # opens the live window
```

The home screen appears within a few seconds: the window runs the boot
ahead of real time (`--slow-boot` shows it at the phone's own pace, about
7.5 s).

<p align="center"><img src="docs/screenshots/window.png" alt="Nokia 105 (TA-1423) live emulator window showing the Series 30+ home screen" width="232"></p>

### Controls

Click the keys on the phone in the window, or use the keyboard:

| Key | Phone |
|---|---|
| Arrow keys | navigation |
| Enter / Space | select (centre key) |
| `[` / F1 | left soft key |
| `]` / F2 / Backspace | right soft key (usually Back) |
| `c` | call (green) |
| Esc | end / power (red); hold to switch off, and on again |
| `0`-`9`, `*`, `#` | keypad |
| `h` | plug / unplug a headset |
| `s` | screenshot: the screen at 3x, and the whole phone, to `out/shots/` |
| `r` | start / stop recording the screen as an animated GIF, to `out/shots/` |
| `p` | plug / unplug the charger |
| `i` | somebody calls the phone (with `--cell`) |
| `-` / `=` | battery 0.1 V lower / higher |
| `t` | show / hide a second window with what the phone's kernel is doing, brought up to date twice a second |
| `m` | show / hide a window with the short messages, and a line to send the phone one (with `--sim-card --cell`) |

The Screenshot and Record buttons under the phone do the same.

## Command-line options

`run.sh` passes its options to `live.py`; `emu.py` runs headless with the
same options and saves every new screen to `out/frames/`.

| Option | |
|---|---|
| `--dump DIR` | directory with `flash.bin` and `bootrom.bin` (default `$NOKIA_DUMP`, `./dump` or `../dump`) |
| `--rtc-time 2026-10-27T10:09:00` | RTC time at power-on (default: now) |
| `--headset` | boot with a headset plugged in |
| `--sim-card [FILE]` | boot with a made-up SIM card in the slot, whose PIN is 1234; FILE keeps what the phone writes on it for the next run ([more](docs/SIM.md)) |
| `--cell [DBM]` | start a made-up GSM network around the phone, only in the emulator, which knows that card; DBM is how loud its nearer cell is, -110 to -47 (default -60); `out/network.log` has what they say ([more](docs/NETWORK.md)) |
| `--sms MS:FROM:TEXT` | with `--cell`: send the phone a short message at emulated time MS; FROM is a number or a name of up to 11 letters; give the option again for more; `out/messages.log` has what the phone got and sent ([more](docs/NETWORK.md#short-messages)) |
| `--ring MS[:NUMBER]` | with `--cell`, have somebody call the phone at an emulated time, from +15550100199 or NUMBER; can be given more than once |
| `--voice SOUND` | what the other party of a call says: a WAV file of 16 bits, or a tone such as `1000hz` (default: nothing) |
| `--microphone SOUND` | what the phone's microphone hears during a call, in the same way; `out/heard.wav` has it as the other party gets it |
| `--memory-card` | boot with an empty made-up memory card in the slot that the firmware looks for ([why](docs/HARDWARE.md#sd-host-controller-0x20700000)) |
| `--computer` | start with the cable to a simulated computer plugged in, which reads what the phone is over USB; `out/usb.log` says what it asked ([more](docs/HARDWARE.md#usb-0x90000000)) |
| `--serial-ports` | have the phone open its AT port on UART 0 and its diagnostic port on UART 1, which its own settings leave closed ([more](#talking-to-the-phone)) |
| `--terminal N` | connect a pseudo-terminal of your computer to UART N (0 or 1); its path is printed at the start |
| `--uart-send MS:N:TEXT` | send TEXT to UART N at an emulated time, e.g. `'10000:0:AT\r'`; can be given more than once |
| `--mute` | don't play sound in the live window (still saved to `out/audio.wav`) |
| `--fresh` | live window: start again from the dump (the previous `state/flash.bin` is kept as `.old`) |
| `--state FILE` | keep the phone's flash in FILE (the live window uses `state/flash.bin`; headless runs start from the dump unless given this) |
| `--scale N` | window pixels per LCD pixel (`live.py`; default: the largest up to 3 that fits the screen, in steps of 0.25) |
| `--no-skin` | show only the screen, without the phone around it (`live.py`) |
| `--slow-boot` | boot at the phone's own pace instead of skipping its waits (`live.py`) |
| `--keys MS:KEY[:HOLD],…` | scripted key presses at emulated times, e.g. `10000:select,12000:down`; `charger`, `computer` and `headset` plug in for HOLD ms, e.g. `12000:charger:60000` |
| `--tasks MS,…` | list the kernel's tasks, queues, timers and memory pools at these emulated times, in `out/threadx.txt` |
| `--force MS:ADDR=VALUE,…` | make the phone fail: at that emulated time store a word in the RAM, or have a peripheral register read as VALUE from then on ([examples](#when-the-phone-hangs)) |
| `--max-blocks N` | stop after N translation blocks (4000 blocks = 1 ms) |
| `--battery-mv MV` | battery voltage at power-on (default: as the saved phone left it, else 3900) |
| `--charger`, `--charge-minutes N` | start with the charger plugged in; minutes to charge from empty to full (default 10) |
| `--no-battery`, `--adc CH=RAW` | other power-supply readings |
| `--break ADDR,…`, `--trace-after BLOCK`, `--trace-addrs LO:HI` | debugging: breakpoints, MMIO trace to `out/mmio_trace.log` |
| `--slow`, `--trace-blocks A:B`, `-v` | per-block Python hook: counts unique blocks, traces blocks (much slower) |

Example, headless: boot, open the menu and save the screens:

```sh
.venv/bin/python -I emu.py --keys 10000:select,12500:down --max-blocks 60000000
```

At the end of a run `out/report.txt` lists the final registers, interrupt
counts and every peripheral register touched; `out/psram.bin` and
`out/iram.bin` are RAM dumps, and `out/unmodelled.log` lists hardware the
firmware used that isn't emulated (a DMA transfer that no device asks for).
`out/uart0.log` and `out/uart1.log` have every byte that the phone sent on its UARTs.
`out/threadx.txt` lists what the phone's kernel was doing at the end, and at
each time given with `--tasks`: every task with its state, what it waits
for and how much of its stack it ever used, and the queues, semaphores,
mutexes, event flags, timers and memory pools. Listing them changes nothing
in the run ([how it is read](docs/HARDWARE.md#threadx)). If the phone hung,
`out/fault.txt` says why ([below](#when-the-phone-hangs)). Silences
longer than five minutes are shortened in `out/audio.wav`. If the emulator
stops on an error of its own, the traceback is in `out/errors.log`, the
phone is saved as usual, and holding the red key in the live window
restarts it. When the PMIC's watchdog restarts the phone, after an assertion or
a hang, the run ends with that as the reason, and in the live window the phone
boots again by itself. Each time the phone boots again in the live window,
its output goes to its own directory, `out/boot2` and so on.

### Talking to the phone

The phone has two UARTs. By itself it only sends a few bytes and lines on them at the start, since its settings
leave its serial ports closed; `--serial-ports` opens them. In the live window:

```sh
./run.sh --serial-ports --terminal 0    # prints: UART 0: /dev/ttys004
screen /dev/ttys004                     # in another terminal, once the home screen is there
```

Type `ATE1` and Enter, blind, and the phone shows what you type from then on: `AT` gives `OK`, `AT+CSQ` the signal. Before the home
screen the phone may take what comes for a factory's tool. In a headless run:

```sh
.venv/bin/python -I emu.py --serial-ports --uart-send '10000:0:AT\r' --max-blocks 60000000
```

UART 1 takes binary packets, and after an assertion, if the phone's log is on, plain keys for its own debug menu:
threads, memory pools, mutexes, the log, any memory. This turns the log on, breaks a queue and asks for the threads
(the menu wants `\n` after a key, Ctrl+J in a terminal):

```sh
.venv/bin/python -I emu.py --serial-ports --max-blocks 60000000 --keys 10500:select \
    --force 1200:0x4318720=1,10000:0x40e33c4=0xf0000000 --uart-send '13000:1:6\n'
```

[docs/HARDWARE.md](docs/HARDWARE.md#uarts-0x83000000-0x84000000) has the packets, the log and what the phone sends. Answers can hold
what is private on the phone, such as its serial number: think before you share the files in `out/`.

### When the phone hangs

An assertion or CPU fault in the firmware, and a loop that waits for hardware
for ever, are explained in the log and in `out/fault.txt`: what failed, with
the firmware's message, file and line if it gives them, or the register that
never changes; the task; and the calls that led there, with the names from
`symbols/`. The run ends once the phone can't go on, with the reason after
`stop:`, in `out/report.txt` and under the live window. A wait counts as
endless after 30 s of emulated time; the phone itself waits for up to 15 s.

To see one, break something. This makes the PMIC's "conversion done" flag
stick at 0, 10 s after reset:

```sh
.venv/bin/python -I emu.py --max-blocks 60000000 --force 10000:0x8200135c=0
```

```
the run ended in a wait for register 0x8200135c (PMIC: ADC done)
  at         15000 ms, block 60000000
  register   0x8200135c (PMIC: ADC done), always 0x0
  waited     4329 ms
  task       CHGMNG_SRV (id 40d8e4c, priority 68)
  calls, the innermost first:
    0x000152d2 in adi_read (0x00015272)
    0x00017abe in adc_read (0x00017a64)
    0x0001b19c in adc0_measure (0x0001b18e)
    0x0001bed0 in adc0_value (0x0001bece)
    0x0001b62c in battery_check (0x0001b61a)
    0x0001baca in charge_thread (0x0001ba56)
    0x0001ac52 in os_thread_shell (0x0001ac40)
    0x040313fa in _tx_thread_shell_entry (0x040313f0)
```

Without `--max-blocks` the run goes on until the wait counts as endless, or the
watchdog restarts the phone because the wait holds up what feeds it.
`--force 10000:0x42bb2b0=0 --keys 10500:select` spoils a semaphore of the
display's, and the next key press fails an assertion;
`--force 10000:0x40e33c4=0xf0000000 --keys 10500:select` gives a queue a bad
pointer, for a data abort. Most of the firmware's assertions have no message:
then the first call listed is all there is to go by. A frame marked `?` is a
guess. Waits in which the task sleeps between two looks aren't recognised
([how it works](docs/HARDWARE.md#assertions-and-faults)).

## Testing

`make unit` needs no dump: it tests the device models on their own, and
the machine running small programs as its boot ROM. It also runs on GitHub
for every push, on Linux and macOS.

`make test` runs those, parses the resource image of your dump and builds it again, byte
for byte, compares the tables of windows, menus and dial codes with `docs/interface/`, and then runs scripted sessions headless and checks them against a
reference recorded earlier from your dump (`make regress` for just these): the boot and a menu tour; an
alarm set, rung and stopped, with the backlight timing out and the torch;
switching off; charging to full; and a flat battery switching the phone
off. Emulation is deterministic, so every log line, screen
and sound sample has to match; a difference is reported with the first
log line, screen and moment of sound that changed, and the changed screen
is saved next to the reference one in `out/test/`. The runs take a few
seconds.

The reference is made from your firmware, so it isn't in the repository:
record it with `make test-update` on a version you trust (a release, say)
before changing anything, and again after a change that is meant to alter
what the phone does.

### Progress page

After the regression runs pass, `make test` measures how much of the
hardware they use is emulated (`make progress` for just that, a few
seconds) and updates `docs/progress.json`, which holds register addresses
and counts but nothing of the firmware. Commit it with your change. Every
push to `main` rebuilds the [page](https://rohit746.github.io/nokia105-emu/)
from that file, the source (registers that have gained a handler or a proof count
right away), this README's Status lists and the git log; `tools/progress.py` says
how things are counted.

A register is modelled, proven storage or not yet looked at. Modelled and proven storage are final, and their sum has to reach 100%.
The proofs are the rows of `registers/`; [its README](registers/README.md) says how
to add one and what counts.

### All tracks

`make tracks` prints every number of the [roadmap](https://github.com/rohit746/nokia105-emu/issues/5):
it runs the scenarios again, builds a Ghidra project from your dump, the blocks
that ran and the ledger's functions, counts, and throws the project away.
Ghidra's analysis is not always the same, so it builds until two projects agree.
It needs `dump/unpacked` ([docs/DUMPING.md](docs/DUMPING.md)), `GHIDRA_HOME` set
to Ghidra 12.1.4, and about four minutes from scratch, or a few seconds when
nothing it depends on changed (below). It writes the counts to
`docs/tracks.json`, from which the progress page shows them, and every computed
call, its kind and its targets or why they aren't known, to
`docs/computed-calls.csv` (docs/HARDWARE.md, "Computed calls"), and checks why
each error Ghidra notes is there against `docs/errors.csv` ("Errors Ghidra
notes"). The boot ROM, the
first boot stage and the code in internal SRAM share addresses with other code,
so they are programs of their own, with numbers of their own beside the tracks.
`make rebuild` makes all of it from your dump and the ledger: a Ghidra project
with the four programs and the ledger's names, the ELF (both in `out/firmware`,
or `OUT=DIR`), then the numbers. It doesn't overwrite a project.
`.venv/bin/python -I tools/tracks.py build P.gpr` makes only the project, and
`functions P.gpr` lists the functions in it. `.venv/bin/python -I
tools/gaps_report.py P.gpr` says how many bytes of the main program are still
undefined, by segment and by what is known of them.

Ghidra runs one at a time for all worktrees of the repository: these commands and
`tools/ledger.py` take a lock in git's common directory and wait, saying who
holds it, while another run does. `GHIDRA_LOG=FILE`, outside the repository,
keeps Ghidra's output with the time of each line, and how long each step took.

Each build is one Ghidra that stays open for all its steps
(`tools/ghidra/Session.java`), and the builds run side by side, each in a project
of its own: as many as half the cores, and as three quarters of the memory
holds with Ghidra's heap (`GHIDRA_HEADLESS_MAXMEM`, 2 GB) and 1 GB beside it for
each. `TRACKS_JOBS=N` runs fewer. Both the scenarios' outputs and what two
agreeing builds said (whole-run and per program) are kept in git's common
directory under digests of all they read (`tools/buildcache.py`): the dump,
emulator, ledger, tools and Ghidra scripts, Ghidra, Java, Python, Capstone and
Unicorn. A run whose inputs are all the same reuses them; a change that only affects the
main program reuses the scenarios and boot programs; `TRACKS_CACHE=0` runs and
builds anyway.

### What is left below L2

    .venv/bin/python -I tools/below_l2.py                        # ps and kern
    .venv/bin/python -I tools/below_l2.py ps 0x8000-0xbfff ...   # segments and ranges
    .venv/bin/python -I tools/below_l2.py --counts kern          # only the counts
    .venv/bin/python -I tools/below_l2.py --counts core          # the core of the user interface (docs/ui-core.csv)
    .venv/bin/python -I tools/below_l2.py calendar alarm         # modules of user (docs/modules.csv)

lists the functions that have no row at L2 or L3 in the ledger: address, bytes,
whether a scenario executes them (`ran`) and what their row has, then the counts
for each segment. A range goes from its first address to its last; without the
last (`0x8000-`) it goes to the end of the segment.

It takes the functions from the build that `make tracks` keeps, and the levels
from `symbols/` as it is now: a new row counts in the next list, in a second and
without Ghidra. A change of the ledger is a change of the build's inputs, though,
so after one the functions are those of the newest build any worktree kept, and a
note says so. That is enough to work with. To prove that nothing is left in a
range, set `GHIDRA_HOME`, run `make tracks` and then the list: it must say 0
below L2 without a note.

## How it works

- **Time** is counted in translation blocks: 4000 blocks are one emulated
  millisecond. A small native block hook (`blockclock.c`, registered
  through Unicorn's C API) counts them and only returns to Python when a
  timer or device event is due or an interrupt can be taken. The same
  file answers the reads of the system's millisecond and 32 kHz counters,
  which the firmware's delay loops are full of. When the firmware executes
  wait-for-interrupt, the emulator skips ahead to the next event; in the
  live window it is paced to the wall clock instead, except during the
  boot while nothing audible plays, after which the RTC is set back by
  the time skipped.
- **Interrupts** come from the device models through the interrupt
  controller; `arm_exc.py` delivers IRQs, FIQs and aborts itself, walking the
  guest's page tables for faulting addresses.
- **Demand paging**: the MMI code is paged in from flash on aborts, with
  the hardware LZMA engine decompressing through `lzma_sprd.c` (Spreadtrum's
  LZMA variant). That keeps the flash controller busy with over half of all
  register accesses, so its registers are handled in C (`sfcregs.c`),
  as is the memory shared with the DSP (`dspmem.c`).
- **Registers**: each device model lists the registers it handles in its
  `registers()` (and `analog_reads()` on the PMIC die); all others are plain
  storage, which `registers/` proves right for some.
- **Display**: the MMI draws into a framebuffer; the LCD controller model
  composes its layers and streams them to the panel model over SPI1.
- **JPEG**: the firmware programs the decoder's tables and scan data; the
  model takes the scan apart with them, puts what it finds into a standard
  JPEG and decodes that with Pillow, then does the hardware's colour
  conversion and scaling.

## Documentation

Hardware, firmware and reverse-engineering notes for the UNISOC / Spreadtrum SC6531E and Nokia 105 (TA-1423, MOCOR / Series 30+):

| Document | Contents |
|---|---|
| [docs/DUMPING.md](docs/DUMPING.md) | Dumping `flash.bin` and `bootrom.bin` from an SC6531E phone with `spd_dump`, and unpacking the firmware for Ghidra |
| [docs/HARDWARE.md](docs/HARDWARE.md) | SC6531E memory map, peripheral register layouts, interrupts, ThreadX internals and firmware addresses |
| [docs/DSP-CODE.md](docs/DSP-CODE.md) | The DSP's program: CEVA TeakLite code, how that was measured, the disassembler and its instruction table, and the processor module for Ghidra |
| [docs/DSP-ROM.md](docs/DSP-ROM.md) | The DSP's mask ROM: what is known of it from outside, the ways to read it, and the one that is ready |
| [docs/NETWORK.md](docs/NETWORK.md) | The made-up GSM network: its cells and layers, how the phone registers, and calls with their sound |
| [docs/BOOT.md](docs/BOOT.md) | Cold boot path from the SC6531E boot ROM and first boot stage to the first ThreadX task |
| [docs/FLASH.md](docs/FLASH.md) | Byte-by-byte map of the 4 MB NOR flash, LZMA pages and NV item storage |
| [docs/PATCHING.md](docs/PATCHING.md) | Changing a text, a picture or a function, the room there is, and what the start checks |
| [docs/FORMATS.md](docs/FORMATS.md) | Every data format of the firmware, and which have a parser that builds the same bytes again |
| [docs/DRIVERS.md](docs/DRIVERS.md) | Firmware drivers, interrupt handlers, log IDs and assertions |
| [docs/MESSAGES.md](docs/MESSAGES.md) | ThreadX task queues and inter-task message map |
| [docs/STACK.md](docs/STACK.md) | The GSM protocol stack, layer by layer: states, timers, messages, and what the made-up network can't drive |
| [docs/DECODERS.md](docs/DECODERS.md) | Decoders of pictures, sounds and voices, and which libraries they are |
| [docs/SOUND.md](docs/SOUND.md) | How a sound gets from a file, a tone or a call to the codec, and what the DSP is handed |
| [docs/RESOURCES.md](docs/RESOURCES.md) | `sres0001` resource image: pictures, animations, ringtones, multi-language strings and fonts |
| [docs/INTERFACE.md](docs/INTERFACE.md) | Series 30+ MMI window, menu, list and dial-code tables, with their handlers |
| [docs/UI-CORE.md](docs/UI-CORE.md) | What every application uses: event loop, windows, messages, controls, drawing and fonts, with an example that runs |
| [docs/APPLICATIONS.md](docs/APPLICATIONS.md) | The applications: how the phone gets into each, its windows, what it keeps in RAM and what it stores |
| [docs/MODULES.md](docs/MODULES.md) | Which code of `user` belongs to which application, protocol layer or library, and how the borders were found |
| [docs/CRAWL.md](docs/CRAWL.md) | The crawler that goes through all menus by itself: what it reached, and why the rest can't be |
| [symbols/README.md](symbols/README.md) | Firmware symbol ledger and Ghidra workflow |
| [registers/README.md](registers/README.md) | Hardware registers proven to be plain storage |

## Layout

| File | |
|---|---|
| `emu.py` | machine: memory map, register file, scheduler, report |
| `options.py` | command-line options |
| `savedphone.py` | the phone's flash, kept between runs |
| `nvstore.py` | the phone's storage in the flash: parses and writes the NV items and the other areas ([docs/FLASH.md](docs/FLASH.md#saved-state)) |
| `records.py` | the records in them: messages, contacts, the call log, alarms, profiles and settings, read and written ([docs/RECORDS.md](docs/RECORDS.md)) |
| `phonefiles.py` | the formats of the phone's own files, such as the names of an alarm's or a contact's tone ([docs/FORMATS.md](docs/FORMATS.md#files)) |
| `blockclock.c`, `tracehook.c` | native block, read and computed-call hooks: the emulated clock and coverage recording |
| `live.py`, `run.sh` | live window |
| `faults.py` | why the phone hangs: assertions, CPU faults and endless waits, with the calls that led there |
| `threadx.py` | what the phone's kernel is doing: tasks, queues, timers, memory pools |
| `skin.py` | the phone drawn around the screen, and where its keys are |
| `arm_exc.py` | exception entry and page-table walks |
| `irq.py` | interrupt controller and timers |
| `counter.py` | the millisecond counter and its alarm |
| `busmon.py` | the bus monitor: stops the phone when a watched address gets a wrong value |
| `sfc.py`, `sfcregs.c`, `lzma_engine.py`, `lzma_sprd.c` | SPI flash, LZMA engine |
| `lcd.py` | LCD controller, SPI1, panel |
| `jpeg_hw.py` | JPEG decoder and colour converter |
| `rotator.py` | the image rotator: turns pictures |
| `tuner.py` | the FM tuner, and the stations it finds |
| `keypad.py`, `eic.py`, `pmic.py`, `adi.py` | keypad, digital EIC, PMIC (RTC, EIC), the bus to it and its ADC |
| `audio.py` | the voice-band codec's FIFOs: sound output |
| `codec.py` | the codec's gains and filters, and the vibration |
| `gpio.py` | the pins and their interrupts |
| `uart.py` | the two UARTs, their logs and terminals |
| `sim.py`, `simcard.py` | the SIM interface, where a card plugs in; a made-up card with a phone book, messages and a menu ([docs/SIM.md](docs/SIM.md)) |
| `sdio.py`, `sdcard.py` | the SD host controller, where a memory card plugs in; a made-up card |
| `usb.py`, `usbhost.py` | the USB device controller, where a computer plugs in; a small simulated computer |
| `lights.py` | screen and keypad backlights, torch |
| `battery.py`, `efuse.py` | battery and charger, and the fuses with the calibration the ADC needs |
| `dma.py` | DMA controller: channels, request lines and lists of transfers |
| `dsp.py`, `dspmem.c` | what the DSP answers: its upload, the start, the power sweep, the search for a cell, blocks to and from one, and the speech of a call ([docs/DSP.md](docs/DSP.md)) |
| `cell.py`, `lapdm.py`, `network.py`, `gsm.py` | the made-up GSM network, in layers: its cells, the link, who is registered, and the messages ([docs/NETWORK.md](docs/NETWORK.md)) |
| `sms.py`, `ussd.py` | its short messages, and the codes and supplementary services that it answers |
| `callcontrol.py`, `speech.py`, `fullrate.c` | calls over that network and the other party; the sounds at both ends; the full rate speech codec ([docs/NETWORK.md](docs/NETWORK.md#a-call)) |
| `syscon.py` | the chip's global registers: resets, clock gates, the memory's power |
| `psram.py` | the PSRAM's mode registers |
| `disasm.py`, `mkelf.py` | helpers: disassemble a range; put the whole firmware and its names in one ELF for Ghidra and REA |
| `tests/test_units.py`, `tests/test_flashmap.py`, `tests/test_resources.py`, `tests/test_dictionaries.py`, `tests/test_interface.py`, `tests/test_applications.py`, `tests/test_nvstore.py`, `tests/test_records.py`, `tests/test_simcard.py`, `tests/test_dsp.py`, `tests/test_network.py`, `tests/test_messages.py`, `tests/test_calls.py`, `tests/test_crawl.py`, `tests/test_mailbox.py`, `tests/test_dspdis.py`, `tests/test_teaksleigh.py`, `tests/test_dsprom.py`, `tests/test_patch.py`, `tests/test_media.py` | `make unit`: tests that need no dump |
| `tests/regress.py` | `make regress`: scripted runs checked against a recorded reference |
| `tools/progress.py` | `make progress`: the progress page |
| `registers/`, `tools/storage.py` | the registers proven to be plain storage, and the check of those rows |
| `tools/tracks.py`, `tools/coverage.py`, `tools/dsp_extract.py` | `make tracks`: all tracks; the blocks that run; the program the DSP is given |
| `tools/below_l2.py` | the functions below L2 in address ranges, and how many each segment has |
| `tools/modules.py` | which module a function of user belongs to: checks the stretches of `docs/modules.csv`, and what crosses their borders, against the firmware (`make modules`, [docs/MODULES.md](docs/MODULES.md)) |
| `tools/veneers.py` | writes `symbols/veneer.csv`, the jump stubs of ps, kern and user, and checks it against the firmware (`make veneers`) |
| `tools/gaps_report.py` | what Code discovery has yet to classify, by segment and kind |
| `tools/headless.py`, `tools/ghidra/` | running Ghidra, and the scripts it runs |
| `tools/boot.py` | the boot path as a run takes it: when each step runs, what it does, the memory map |
| `tools/messages.py` | the messages between the phone's tasks: traces them, and checks `docs/messages.csv` and `docs/queues.csv` |
| `tools/mailbox.py`, `tools/dspaccess.py` | every access to the memory shared with the DSP: checks `docs/dsp-memory.csv` and `docs/dsp-messages.csv` against the code (`make mailbox`) |
| `tools/dspplay.py` | what goes by between the phone and its DSP, also with an answer left out or with the made-up network; `tests/sessions/` has it |
| `tools/dspdis.py`, `tools/teak.py` | disassembles the DSP's program, and measures which instruction set it has (`make dspcode`); the table of its instructions, `docs/teak-instructions.csv` ([docs/DSP-CODE.md](docs/DSP-CODE.md)) |
| `tools/dsprom.py`, `tools/teakrun.py`, `tools/romcopy/` | the DSP's ROM: what its program says of it, and a way to read it, tried on a made-up one (`make dsprom`, [docs/DSP-ROM.md](docs/DSP-ROM.md)); the assembler for it |
| `tools/dspghidra.py`, `tools/teaksleigh.py`, `tools/teaklite/` | the processor module of the DSP for Ghidra, made from that table and `docs/teak-effects.csv`; the DSP's program in a project of its own; `make dspghidra` checks both |
| `tools/teakra_check.py`, `tools/teakra_dump.cpp`, `tools/teak_effects.py`, `tools/teakra_effects.cpp` | compare that table and those effects with teakra, which isn't part of the repository (`make dspeffects`) |
| `tools/nv_items.py` | who reads and writes each item of the storage: checks `docs/nv-items.csv` and `nvstore.py` (`make storage`) |
| `tools/user_records.py` | writes made-up records, looks what the emulated phone shows of them, and checks `records.py` and `docs/records.csv` (`make records`) |
| `tools/sim_runs.py` | what the phone does with the made-up SIM card, and what it asks it for: checks `docs/sim-commands.csv` (`make sim`) |
| `tools/cell_runs.py` | what the phone does with the made-up network: that it registers, step by step, and what it shows (`make cell`) |
| `tools/stack_runs.py` | which functions of the protocol stack run with the made-up network, with what they return and call (docs/STACK.md) |
| `tools/message_runs.py` | what the phone does with that network's short messages and codes (`make sms`) |
| `tools/call_runs.py` | the same for calls: made, taken, refused and missed, and the sound at both ends, measured (`make calls`) |
| `tools/formats.py` | the list of the data formats, `docs/formats.csv`: checks it and counts those with a parser (`make formats`) |
| `tools/flashimage.py`, `tools/lzma_pack.py`, `tools/dspimage.py` | the firmware in the flash and the DSP's programs in it: taken apart and built again, byte for byte, compressed streams included (`make image`) |
| `tools/patch.py`, `tools/patches/` | changes a text, a picture and a function of the firmware, builds the flash again, starts it and looks for each effect (`make patch`, [docs/PATCHING.md](docs/PATCHING.md)) |
| `tools/drivers.py`, `tools/driver_ids.py` | what the drivers and interrupt handlers do in a run; which of them raises which log ID or assertion ([docs/DRIVERS.md](docs/DRIVERS.md)) |
| `tools/resources.py`, `tools/pictures.py`, `tools/fonts.py`, `tools/dictionaries.py` | the resource image: parses it, builds it again (`make resources`) and writes its contents to files that stay with you ([docs/RESOURCES.md](docs/RESOURCES.md)) |
| `tools/resource_runs.py`, `tools/dictionary_runs.py` | its decoders against the firmware's own code |
| `tools/media_runs.py` | pictures and sounds of our own through the firmware's decoders, compared with what they should give (`make media`, [docs/DECODERS.md](docs/DECODERS.md)) |
| `tools/interface.py`, `docs/interface/` | the windows, menus, lists and dial codes with their functions and where they lead: for Python, and checked against the dump (`make interface`) |
| `tools/uitables.py`, `tools/uiflow.py` | the formats of those tables; follows the firmware's code to see where an entry leads |
| `tools/uirun.py` | opens windows, chooses items and dials codes in the emulator, and looks whether the function named runs |
| `tools/uiwindow.py` | windows of our own on the firmware's window manager: a list, an edit box and a text, and whether the messages come as [docs/UI-CORE.md](docs/UI-CORE.md) says (`make interface`) |
| `tools/applications.py` | goes through each of the 902 entry points of the applications in the emulator and notes what that shows, `docs/applications.csv` (`make applications`, [docs/APPLICATIONS.md](docs/APPLICATIONS.md)) |
| `tools/crawl.py`, `tools/starts.py`, `tools/screens.py`, `tools/reach.py`, `docs/crawl/` | goes through the menus by itself, reads the open windows from the phone's RAM, and ticks off the tables of the interface (`make crawl`, [docs/CRAWL.md](docs/CRAWL.md)) |
| `tools/segments.py` | the unpacked firmware's segments, and the boot programs' |
| `tools/setup_worktree.py` | makes a git worktree ready: environment, dump, reference |
| `symbols/`, `tools/ledger.py` | names for the firmware's functions and data, and moving them to and from Ghidra |
| `tools/citations.py` | the firmware addresses the repository cites, which must all be in `symbols/` |
| `AGENTS.md` | rules for coding agents |
| `third_party/lzmadec.h` | LZMA decoder from spreadtrum_flash (public domain) |
| `third_party/lzma/`, `tools/lzma_pack.c` | LZMA encoder of the LZMA SDK (public domain), and the library made of it |

## Credits

- [spreadtrum_flash](https://github.com/ilyakurdyukov/spreadtrum_flash) and
  [fpdoom](https://github.com/ilyakurdyukov/fpdoom) by Ilya Kurdyukov: the
  dumping tools, the LZMA decoder, and register layouts for SC6531E
  peripherals that made this possible.
- [GBATEK](https://problemkaputt.de/gbatek.htm) by Martin Korth: the
  encodings of the DSP's instructions. And
  [teakra](https://github.com/wwylele/teakra) by wwylele: the disassembler and
  the interpreter that ours are compared with, and most of what is known here
  of what the instructions do.
- [Unicorn](https://www.unicorn-engine.org/),
  [Capstone](https://www.capstone-engine.org/) and
  [Pillow](https://python-pillow.org/).

## Legal

This project contains no firmware or code from Nokia, HMD Global or UNISOC.
It was written by observing how the phone's firmware uses its hardware.
Nokia is a trademark of Nokia Corporation; this project is not affiliated
with or endorsed by Nokia, HMD Global or UNISOC. Screenshots show the
phone's own interface, running in the emulator; the phone around the
screen in the live window is drawn by `skin.py`. Only use firmware you
dumped from a phone you own.

## License

MIT, see [LICENSE](LICENSE). `third_party/lzmadec.h` and `third_party/lzma/` are public domain.
