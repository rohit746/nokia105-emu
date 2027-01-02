# The modules of the applications

`user`, the segment at `0x08000000`, holds every application of the Nokia 105 (TA-1423,
Series 30+ / MOCOR), and also the GSM protocol stack, the file systems, the camera
block's driver and several libraries. This file says which code belongs to what, for whoever
explains one of them next. [UI-CORE.md](UI-CORE.md) has the part all applications share.

**Inferred**: the borders and nearly all names are read from the code. A function's row in
`symbols/` says more only where it is at L2 or better.

## The table

[modules.csv](modules.csv) has 358 stretches of code outside the user interface's core, and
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
| with the protocol stack ([STACK.md](STACK.md)) | 17,351 | 0 | 0 | 8,356 | 6,395 | 2,600 |
| with the rest of picture and sound ([SOUND.md](SOUND.md)) | 17,352 | 0 | 0 | 7,516 | 6,864 | 2,972 |

The first four more are a jump stub nothing calls, the handlers of two timers, which the
build finds now that the code around them has rows, and a handler of signals that only a
table leads to (`0x08000ff8`). In the last step five functions came that only tables of MIDI's and the audio service's players lead to,
and four went that were parts of others.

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

The column `crossing` is that count. Of the 358 borders 288 have 0, 26 have 1, and 16 have 5 or more.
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
| `sfs`, `fat`, `sdio`, `secure` | 503 | 85,150 | file requests, FAT, the memory card, secrets in files |
| `audio`, `player`, `midi`, `voice` | 1,050 | 135,162 | the audio service, MP3 and WAV, MIDI, the voice engine, recording: [SOUND.md](SOUND.md) |
| `image`, `isp`, `jpeg`, `jpeglib` | 859 | 154,232 | GIF, BMP, [the service that scales](#the-service-that-scales), JPEG in the block and in software |
| `at`, `pc`, `factory`, `engineering` | 670 | 100,818 | AT commands, a program on a computer, tests, the engineering menu |
| `crypto`, `gzip`, `text`, `maths`, `libc` | 434 | 83,080 | libraries; the compiler's helpers in `maths` have rows of the module `runtime` |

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

## The service that scales

`isp` is the part of the camera's service that is left, and the decoder that uses it. TASK_ISP_SERVICE (`0x080137b2`) has one user at a time
(`0x0801399a`) and takes these messages:

| Message | What | Sent by |
|---|---|---|
| 1, 2 | open and close | `0x0801399a`, `0x08013a64` |
| 3 | a picture or a slice of it is done | the converter's interrupt (`0x0800f720`) |
| 4, 5 | set a mode up, and start it | `0x08013b7e`, `0x08013be2`, with mode 4 only |
| 6, 7 | give the converter back; show a picture on a layer | nothing |

**Mode 4** has [the converter](HARDWARE.md#jpeg-decoder-0x20200000--0x20210000) scale a picture, from 64 times smaller to 4 times larger, in slices of 128 lines when a line has more than
480 dots (`0x08013d78`, `0x080120c8`). Its users are the decoding of JPEGs (`0x08262942`), which hands it the lines as the block makes them, the scaler of pictures
(`0x08107c60`) and `0x082638a6`. The start of the phone and JPEG files run it (observed: `tools/drivers.py day --module isp`, `tools/media_runs.py jpeg`).

### What nothing can reach

The other modes are for a camera: 1 a film, 2 a still picture, 3 a preview, 7 a film from memory, 8 and 0x11 a video call, 0x12, 0x14, 0x15 and 0x16 previews with a second
picture. The phone has no camera, and the firmware no driver for one. **Inferred**, from all callers and all pointers in the firmware:

- Message 4 is put together at one place, `0x08013b7e`, which writes the mode 4 into it, and message 5 at `0x08013be2`, likewise. The task chooses the mode by those (`0x080127cc`, `0x08010b6e`).
- What comes after a picture is chosen by the mode that runs (`0x0801348e`).
- The two functions that an owner of a capture could have called with its pictures, at `0x04333a6c` and `0x04333a74`, are cleared and read, but never set.
- The picture block's own capture is started by `0x0800f8c4`, and only those modes call that.

So these 50 functions, 11,696 bytes, can't run. Their rows say so.

| | Functions |
|---|---|
| setting a mode up, message 4 | `0x08011bc8`, `0x08011ce6`, `0x08011d36`, `0x08011d98`, `0x08011f26`, `0x08012266`, `0x08012368`, `0x0801263a`, `0x080126f4`, `0x08012ed4`, `0x08014052` |
| starting one, message 5 | `0x0800fef2`, `0x0800fff2`, `0x0801016e`, `0x08010220`, `0x0801063a`, `0x08010754`, `0x08010896`, `0x08010a2e`, `0x08013eb4`, `0x08013f22` |
| a captured picture, message 3 | `0x0800fa62`, `0x08012bc0`, `0x08012cea`, `0x08012f3e`, `0x08013210` |
| errors and the end of a capture | `0x0800f5ac`, `0x0800f666`, `0x0800f6a4`, `0x0800f6e2`, `0x0801087a`, `0x08010a0c` |
| three pictures in turn | `0x0800fa54`, `0x0800fc30`, `0x08013e44` |
| onto the screen, message 7 | `0x0800f3a4`, `0x0800fc38`, `0x08011ad8`, `0x08012a34`, `0x08013e0c`, `0x08013e20`, `0x080140d2` |
| the owner's functions and their mutexes | `0x08013e6a`, `0x08013e7a`, `0x08013e8e`, `0x0801417a`, `0x0801418c`, `0x080141a2` |
| `jpeg`: the block takes pictures | `0x0800f774`, `0x0800f8c4` |

What stays useful of the capture is in functions that mode 4 and the decoder share, such as the memory (`0x08010ca0`) and the converter's settings.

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

**Media ([#66](https://github.com/rohit746/nokia105-emu/issues/66))** is read too: `jpeglib`, `jpeg`, `image`, `midi`, `voice`, `player`, `audio` and `isp`
have no function below L2. [DECODERS.md](DECODERS.md) has the formats, [SOUND.md](SOUND.md) the way of a sound to the codec. What is missing is how the DSP
decodes the frames of MP3 and AMR, which needs its program ([#62](https://github.com/rohit746/nokia105-emu/issues/62)).

**Unused code ([#67](https://github.com/rohit746/nokia105-emu/issues/67)).** The modules that no scenario enters, or hardly: `jpeglib` (JPEGs in passes reach it, `tools/media_runs.py`),
`phonebook`, `gzip`, `doodle`, `crossy` and `racing` (0 functions run), `calendar`, `pc`, `vcard`, `calls` and
`calculator` (1). Most of these are only not reached yet. Better candidates are the older
windows in `settings` and `calls`, the browser's address box in `files`, the 50 functions of [the camera](#what-nothing-can-reach),
the turning of pictures above, and in `midi` the tone sequences (`0x08104b80` to `0x081053d4`, opened by `0x080e55b8`, which nothing calls).
