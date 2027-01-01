# The modules of the applications

`user`, the segment at `0x08000000`, holds every application of the Nokia 105 (TA-1423,
Series 30+ / MOCOR), and also the GSM protocol stack, the file systems, the camera
block's driver and several libraries. This file says which code belongs to what, for whoever
explains one of them next. [UI-CORE.md](UI-CORE.md) has the part all applications share.

**Inferred**: the borders and nearly all names are read from the code. A function's row in
`symbols/` says more only where it is at L2 or better.

## The table

[modules.csv](modules.csv) has 354 stretches of code outside the user interface's core, and
[ui-core.csv](ui-core.csv) the 71 of the core. Together they hold each function of `user`
exactly once, except the 1,188 jump stubs, which lie among the compiler's helpers. The
columns are the module, the first function, the last one, what crosses the border before the first
one, and what the code does.

    .venv/bin/python -I tools/modules.py                       # the modules and their levels
    .venv/bin/python -I tools/modules.py calendar 0x0801b3b8   # the stretches of a module, or of an address
    .venv/bin/python -I tools/below_l2.py calendar             # its functions below L2

| `user` | Functions | no row | L0 | L1 | L2 | L3 |
|---|---:|---:|---:|---:|---:|---:|
| before | 17,347 | 12,029 | 248 | 1,108 | 2,659 | 1,303 |
| now | 17,350 | 0 | 0 | 12,205 | 3,842 | 1,303 |
| with the decoders ([DECODERS.md](DECODERS.md)) | 17,350 | 0 | 0 | 11,238 | 4,273 | 1,839 |
| with the entry points of the applications ([APPLICATIONS.md](APPLICATIONS.md)) | 17,351 | 0 | 0 | 10,488 | 5,024 | 1,839 |

The four more are a jump stub nothing calls, the handlers of two timers, which the
build finds now that the code around them has rows, and a handler of signals that only a
table leads to (`0x08000ff8`).

## How the borders were found

The linker keeps an object file together, and in `user` the files of an application often lie
next to each other. So a module is a few stretches of addresses, not a list of functions.
A border is found in two steps:

1. **Nothing private crosses it.** A function calls the others of its file and shares
   variables with them. `tools/modules.py` counts, for each place between two functions, the calls and
   literals that go from one side to the other, and the words in RAM that a function on each side
   has in its literals, both within 60 functions. Across a border between two files
   this is 0. Between the other functions the median is 14, but 7% of those places have 0 too,
   so a 0 alone proves nothing.
2. **What the code does changes there**: the ids of its windows and items (the upper half is the
   module's number, [INTERFACE.md](INTERFACE.md#ids)), the signals it sends and takes
   ([MESSAGES.md](MESSAGES.md)), the texts, the table that leads to it.

The column `crossing` is that count. Of the 354 borders 284 have 0, 26 have 1, and 16 have 5 or more.
Those 16 are cuts inside a group of files that work closely together, made where the subject changes:

| At | Crossing | Between |
|---|---:|---|
| `0x0802ae6c` | 34 | the lists of files and the files by path |
| `0x0804e8c6` | 31 | the core's password popup and the questions for a PIN |
| `0x0803222c` | 24 | the phone book's list and the contacts in files |
| `0x08000ef4`, `0x080041e2`, `0x080043dc`, `0x080044b0` | 12, 12, 5, 7 | SIM, network and power, which start together |
| `0x081937c0` | 12 | sounds, and the older settings of networks |
| `0x0827e7a0` | 11 | the scaler and the JPEG decoder in software |
| `0x08297bf4`, `0x08297c64`, `0x08297cb0` | 9 to 10 | single functions among the compiler's helpers |
| `0x0800ada4`, `0x0806ca2a`, `0x08181c90`, `0x0821db28` | 5 to 7 | |

`tools/modules.py check`, part of `make test`, counts them again from the firmware, and fails if a
function lies in no stretch.

A row that was in the ledger before keeps its module, even where the stretch has another: `nv`,
`signals` and `tasks` go across all applications by design.

## The modules

Functions and bytes are those of the stretches, without the core's.

| Applications | Functions | Bytes | |
|---|---:|---:|---|
| `settings` | 907 | 103,262 | two generations: `settings_old_*` has its own windows for nearly everything |
| `messages` | 787 | 131,428 | lists, editor, templates, broadcast, sending in parts |
| `contacts` | 724 | 74,988 | contacts in files and on the SIM, favourites, blocked callers, fixed dialling |
| `phonebook` | 198 | 35,558 | the windows to edit, search, copy and group them |
| `call`, `dialer`, `calls` | 608 | 87,716 | calls, what a dialled text means, the log |
| `files`, `usb`, `vcard` | 435 | 73,138 | the file manager, the cable, contacts as files |
| `home`, `statusbar`, `profile`, `power` | 431 | 36,300 | home screen, icons, profiles, on and off |
| `calendar`, `alarm`, `calculator`, `torch` | 366 | 69,692 | |
| `radio`, `sound` | 307 | 32,864 | the radio's windows and stations; what sounds when |
| `sim`, `pin` | 937 | 129,120 | the card's driver, files and locks; the questions for codes |
| `push`, `sos`, `event`, `app`, `product` | 149 | 16,240 | messages with links, emergency messages, small helpers |

| Third parties | Functions | Bytes | |
|---|---:|---:|---|
| `tetris`, `games`, `doodle`, `crossy`, `racing`, `snake` | 648 | 65,080 | games with trials that are bought by message |
| `funbox` | 121 | 8,656 | a shop of services by message and call |
| `pay` | 299 | 39,108 | payments by message, with keys of their own |

| Below the applications | Functions | Bytes | |
|---|---:|---:|---|
| `mn`, `cc`, `ss`, `sms`, `cbs`, `network` | 1,376 | 146,388 | network layer for the applications, call control, supplementary services, short messages, broadcast |
| `mm`, `rr`, `rrc`, `dl` | 846 | 116,108 | mobility, radio resources, choice of the cell, data link: [STACK.md](STACK.md) |
| `stk` | 436 | 61,910 | SIM toolkit: commands, answers, windows |
| `sfs`, `fat`, `sdio`, `secure` | 495 | 84,654 | file requests, FAT, the memory card, secrets in files |
| `audio`, `player`, `midi`, `voice` | 1,054 | 136,316 | the audio service, MP3 and WAV, MIDI, the voice engine, recording |
| `image`, `isp`, `jpeg`, `jpeglib` | 873 | 156,302 | GIF, BMP, scaling, the camera's image block, JPEG in the block and in software |
| `at`, `pc`, `factory`, `engineering` | 670 | 100,818 | AT commands, a program on a computer, tests, the engineering menu |
| `crypto`, `gzip`, `text`, `maths`, `libc` | 423 | 80,030 | libraries; the compiler's helpers in `maths` have rows of the module `runtime` |

## What the names say

A name at L1 says what the code shows, no more. Of the 11,097 new ones 790 are functions of one
step: they return, give a constant, or read or write one word. Nothing tells what those were for,
so their rows say that, and the name has the shape and the address (`home_nothing_047d98`,
`sim_word_8_get`).

**Whether the subject is right** was checked by group, because a wrong word for a whole group misleads
more than a wrong name. A group is the functions of one stretch whose names start with the same
word, 1,182 in all. For each the evidence came first and the name after: a text or picture it
shows, the window or menu that opens it, a file name, a signal, an NV item, a driver, or a
standard's numbers and formats.

| Groups | |
|---|---:|
| confirmed | 1,076 |
| renamed, in whole or in part | 28 |
| of these, left unconfirmed under a neutral word | 7 |
| helpers whose names claim no subject, such as copying text | 78 |

The 7 are `voice_level_gain_*`, `home_five_keys_*`, `rrc_given_cells_*`, the one range that
`rrc_scan_*` leaves out, `power_on_question_window` with its neighbour, and
`sim_flags_6c_6d_are_set` with its stub; their rows say so. A confirmed subject isn't a
confirmed name: single functions in these groups can still be wrong, and the passes to L2 read each again.

One group is worth knowing: the code that turns pictures by any angle (`0x082813c4`) calls 5
stubs from `0x0829784c` on that go into the flash at its second address, where no function
starts. What they lead to isn't in this firmware.

## How the next passes could be split

**Applications.** Their 902 entry points are at L2 or L3, with a run each ([APPLICATIONS.md](APPLICATIONS.md),
[#65](https://github.com/rohit746/nokia105-emu/issues/65)). Behind them 6,358 functions are still at L1. Runs of about the same size:

1. `phonebook` and `contacts`
2. `messages` and `push`
3. `call`, `calls`, `dialer` and `sos`
4. `settings`, the new ones (`settings_tones_*`, `settings_go_to_*` and the like), `profile` and `sound`
5. `settings_old_*`
6. `home`, `statusbar`, `power`, `calendar`, `alarm`, `calculator` and `torch`
7. `files`, `usb`, `vcard` and `radio`
8. `sim`, `pin` and `stk`
9. the games, `funbox` and `pay`
10. `engineering`, `factory`, `at` and `pc`

**The protocol stack ([#215](https://github.com/rohit746/nokia105-emu/issues/215))**, `mn`, `cc`, `ss`, `sms`, `mm`, `rr`, `rrc`, `dl`, `cbs` and `network`, is read:
all of its 2,222 functions are at L2 or L3, and [STACK.md](STACK.md) describes each layer.

**Media ([#66](https://github.com/rohit746/nokia105-emu/issues/66)).** The decoders are done ([DECODERS.md](DECODERS.md)): `jpeglib`, `jpeg`, `image`,
`midi`, `voice`, and of `player` and `audio` what reads and decodes WAV and the heads of MP3. What is left is around them:

1. `isp` (207): the image block's rows, bands and thumbnails for JPEG, scaling, and the camera's capture, which this phone has no camera for
2. `player` (94): the recorder, and the requests that the applications make
3. `audio`, the services (about 250): devices, controllers, modes, volume, the equalizer and the records of their settings
4. `audio`, the ways of the sound (about 290): the DSP's queues, MP3 and speech through it, tones, the radio, what is heard and sent in a call

**Unused code ([#67](https://github.com/rohit746/nokia105-emu/issues/67)).** The modules that no scenario enters, or hardly: `jpeglib` (JPEGs in passes reach it, `tools/media_runs.py`),
`phonebook`, `gzip`, `doodle`, `crossy` and `racing` (0 functions run), `calendar`, `pc`, `vcard`, `calls` and
`calculator` (1). Most of these are only not reached yet. Better candidates are the older
windows in `settings` and `calls`, the browser's address box in `files`, `isp`'s capture,
the turning of pictures above, and in `midi` the tone sequences (`0x08104b80` to `0x081053d4`, opened by `0x080e55b8`, which nothing calls).
