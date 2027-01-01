# The applications and how the phone gets into them

What the Nokia 105 (TA-1423, Series 30+ / MOCOR) has for its owner: the phone book, messages,
calls, settings and so on, up to the factory's tests. This file says for each where the phone enters it, which
windows it has, what it keeps in RAM while it runs, and what it stores.
[UI-CORE.md](UI-CORE.md) has what they share, [INTERFACE.md](INTERFACE.md) the tables that lead to them,
[MODULES.md](MODULES.md) which code is whose and [RECORDS.md](RECORDS.md) what is inside the records.

"Observed" means that a run of the emulator shows it. What a function does beyond what its run shows is read from
its code (**inferred**); its row in `symbols/` says so.

## In short

An **entry point** is a function through which the phone gets into an application: the function of a window,
what an item of a menu, a line of a list or a dial code calls, the function of an applet, or what the
applications' thread calls with a signal. There are 902, and each is at L2 or L3 in the ledger, with a run
that goes in there and shows what it does.

| | Entry points | of them windows | below L2 before | L2 now | L3 now |
|---|---:|---:|---:|---:|---:|
| phone book | 56 | 29 | 50 | 56 | 0 |
| messages | 142 | 82 | 116 | 142 | 0 |
| calls | 79 | 29 | 50 | 74 | 5 |
| settings | 164 | 99 | 140 | 159 | 5 |
| clock and calendar | 60 | 30 | 49 | 59 | 1 |
| radio | 18 | 8 | 12 | 18 | 0 |
| torch | 2 | 1 | 2 | 2 | 0 |
| games | 58 | 43 | 49 | 56 | 2 |
| SIM | 33 | 22 | 28 | 33 | 0 |
| tools | 54 | 43 | 50 | 54 | 0 |
| home | 33 | 12 | 17 | 33 | 0 |
| factory and engineering | 175 | 120 | 160 | 167 | 8 |
| audio and ringtones | 13 | 11 | 13 | 13 | 0 |
| shared | 15 | 13 | 2 | 6 | 9 |
| **all** | 902 | 542 | 738 | 872 | 30 |

"below L2 before" is where they were when the list was made. `tools/applications.py counts` prints the rest of this table.

[applications.csv](applications.csv) has a line for each:

| Column | |
|---|---|
| `application` | the sections below |
| `function` | its address; `symbols/` says what it does |
| `kinds` | `window`, `item` of a menu, `line` of a list, `code` that is dialled, `applet`, `signal` |
| `by` | the windows, items, lines, codes and signals that lead to it, as in `docs/interface/` |
| `way` | the steps of its run, from the home screen |
| `shows` | what the run does that a phone left alone doesn't: windows it opens, NV items it writes, deletes and reads, the numbers of the texts it takes, what a called function gives back |

The runs are on a phone with made-up contacts, messages, calls and alarms. To see one:

    .venv/bin/python -I tools/applications.py run 0x080ab6f2                    # the run of a function
    .venv/bin/python -I tools/applications.py run radio --screens out/radio     # all of an application, with the screens
    .venv/bin/python -I tools/applications.py run 0x080ab6f2 --way "s; u; s"    # the same function on another way

`make applications`, part of `make test`, compares the list with the interface's tables and your dump, wants each
at L2 or L3 with a run that got there, and does every eighth run again, and those that changed since `origin/main`.

### How they are entered

- **A window** is opened by its table ([INTERFACE.md](INTERFACE.md#windows)). Its function gets `0xf021` when it opens,
  `0xf025` to draw and `0xf022` when it closes, and the keys in between ([UI-CORE.md](UI-CORE.md#a-windows-function)).
- **Applets** are four: the home screen with all that has none of its own (`0x080011fe`), the phone book (`0x081b98dc`), the calls
  (`0x08026128`) and GS Pay (`0x08067cc2`). Each has one function: `0xf011` when it starts, `0xf012` when it ends and
  `0xf014` when it comes to the front.
- **Signals** from other tasks go through a table of 87 ranges (`0x0829b4b4`, **observed**): `0x040207e0` looks for the range that a
  signal lies in and calls the function of that range's object. The object is in RAM, and an application puts its function there when the phone starts.

## Phone book

Windows `0d:` (the phone book's applet) and `27:` (the newer lists). Menu, Contacts.

- **Ways in:** Names opens the list (`0x0805059a`), Search the box for the first letters (`0x0805067a`); adding, editing, deleting, copying and moving
  are lines of the same menu. The speed dial is window `27:0005`, screened numbers are `0x080ab6f2`, fixed dialling is `0x08051f24`.
- **State:** the applet's object at `0x04301300`; the screened numbers at `0x04357348`, and at `0x043575ca` whether their list is open.
- **Storage:** contacts (from item 0x547), their groups (0x537), favourites with pictures (0x526, 0x52f), the key each is on (0x525), screened
  numbers (0x52e), how the list looks (0x524).

## Messages

Windows `06:` and, for messages of the network's services, `1c:`. Menu, Messages.

- **Ways in:** Create message opens the editor (`0x081bd5aa` from other applications), Inbox, Sent items and Drafts a list of the folder, Broadcast
  the topics (`06:003c`) and what came (`06:0039`). A message that arrives comes as a signal and opens its note over anything else.
- **State:** the message in work at `0x04348290`, whether it is kept once sent at `0x04348284`; the message that is shown at `0x043490c4`; the phone
  numbers found in it from `0x0434cfe8` on; the lists of people at `0x0434aecc`; topics at `0x0434d060` and the broadcasts
  that came at `0x042fd3f0`.
- **Storage:** 500 places from item 0x2ee on, their order, marks and counts (0x2de, 0x2e7, 0x2e8, 0x2ec), templates (0x2dd), lists of people (0x2ed), broadcasts
  (0x4e2) with their topics, languages and counts (0x2e1 to 0x2e6), and the settings (0x2d7 to 0x2dc, 0x2ea). Item 0x2d9 says whether a message that was sent is kept.

## Calls

Windows `0b:`, and some of the settings' (`26:`) for SOS and services. The call key, or Menu, Call logs.

- **Ways in:** `0x081a6cdc` starts every call, whoever asks. It tries the number as a code of the phone first, then, during a call, as digits for hold and conference, and
  calls it last. A call that comes in is a signal for the calls' applet. The logs are one window, `0b:0041`, for missed, dialled and received calls.
- **State:** up to seven calls of 0x1e4 bytes at `0x04345b78`, their number at `0x04345964`, the one that the keys work on at `0x04345965` and the SIM at `0x04345960`; the applet's
  object at `0x042fd078`; the log that is shown at `0x04301324` and the entry chosen in it at `0x04372a50`; the service that a setting asks the network about at `0x04301154`.
- **Storage:** the log (from item 0x51b, its head in 0x51a), the missed calls not yet seen (0x515), the timers (0x516 to 0x519), what happens during and after a call (0xd57 to 0xd5b),
  automatic redial and the own number (0xd91, 0xd92), SOS: whether it is on, its message and its numbers (0xd86 to 0xd8a).

## Settings

Windows `26:`. Menu, Settings.

- **Ways in:** two generations. The newer one is lists whose lines carry their functions. The older one (`settings_old_*`) is
  windows by table, and many of them show lines without texts on this phone. Diverts, call waiting, barring and the closed user group ask the network.
- **State:** the profile that is changed at `0x042fd08d`, the black- and whitelist at `0x042fb4f4` and `0x042fb4f8`, the picture chosen as
  the wallpaper at `0x04304774`, the function that waits for the phone's code at `0x042fb500`.
- **Storage:** items 0xd54 to 0xdb1, one or a few for each setting: profiles (0xd9d on, the current one 0xd9b), language (0xdaa), codes (0xd68, 0xd94, 0xda7), which applications ask for
  the code (0xd61), wallpaper (0xd96), light (0xd99, 0xd9a), Go to (0xdaf, 0xdb0), black- and whitelist (0xd78 to 0xd7f), flight mode (0xd6c).

**Audio and ringtones** are 13 of these windows: the tones, volumes and alerts of the profiles. What an older window chooses goes into the profile's record with the one change,
and a tone plays while the list is on it.

## Clock and calendar

Windows `12:`. Menu, Alarm, and Menu, Calendar.

- **Ways in:** the alarm's menu (`12:0003`), the month (`12:001d`), whose left key opens what can be done with a day, and Create reminder in Go to (`0x0809e3bc`). An alarm that rings opens its window over anything else,
  and can switch the phone on. The older forms for alarms (`12:0017`) and days (`12:0035`) are still there.
- **State:** the alarm that is changed, its number at `0x04344d54` and its record at `0x04344d5c`; the day the calendar is on at `0x04345828`; the reminder in work at `0x04304420`; the reminders nobody saw from `0x043721a0` on.
- **Storage:** 21 alarms and reminders in items 0xd31 and 0xd32, and the clock's base in item 0x10.

## Radio

Windows `07:` and the choice of a station, `0078`. Menu, Radio.

- **Ways in:** the item (`0x08047b44`) opens the radio, which goes on playing behind other windows. Search, the stations and a frequency to type are lines of its menu.
- **State:** the station's number at `0x043046c2`, the band's ends at `0x043010f4`, what the box for a name or a frequency is for at `0x043046d8`.
- **Storage:** what played last (item 0x4ec) and the stations (0x4ed).

## Torch

One window, `11:0025`, the list On and Off behind the item Flashlight (`0x081d48e4`); Go to has it as one line. It keeps nothing.

## Games

The pack of Doodle Jump, Crossy Road and Racing Attack (`21:`), Tetris (`22:`, `23:`), Snake (`24:`) and the Funbox service (`25:`).

- **Ways in:** an item of the main menu for each. Snake is free. The others open a menu to buy them, to enter a code or to play one of a few trials; buying sends messages that cost money.
- **State:** the pack's menu at `0x04357d88`, with the word at `0x04357db0` for a game that is stopped; lives at `0x04304c20`; Snake's level at `0x04304bc4` and whether it is stopped at `0x04304baf`; Tetris at `0x04372b00`.
- **Storage:** items 0xd4b to 0xd4d for the pack, 0xd4e for Tetris, 0xd4f to 0xd52 for Snake's level, kind, scores and sound, 0xd53 for Funbox.
- Tetris has settings that this phone never makes room for: `0x081da4c4` gives the address 0 for them, so the windows for level, scores and sound
  (`22:0003`, `22:0004`, `22:0006`) write to or read from there; the phone stops in some of them (**observed**).

## SIM

Windows `0e:` (what a SIM's own menu and its commands show) and those for PIN, PUK and SIM lock, without a module.

- **Ways in:** nearly all by signals. `0x0800239c` takes those of SIM, network, battery and USB, and `0x080479fe` the commands of the SIM, a function for each. `0x08000ff8` takes what changes in the list of fixed numbers.
  A SIM that wants its PIN is the signal 0xa10b, and `0x08001cee` asks for it. `*#06#` is `0x08187394`.
- Windows `0039` and `003a`, once taken for PIN and PUK, are the **new** PIN after the unblocking code, and the same once more; window `0043` is the box for an emergency number.
- **State:** the SIM whose PIN is asked for at `0x042fa128`; the SIM's menu at `0x04304374` and the list it wants a choice from at `0x04304378`.
- **Storage:** SIM lock (items 0x1f0 to 0x1f2, the tries 0x2c5), which SIM and card were seen last (0x2bc, 0x2bd), the network's name from the SIM (0x2be).

## Tools

- **Calculator**, `11:0001`. State: the error it will show at `0x04304130`. Window `0c:0005`, which lies among its functions, isn't part of it: it is the box for an answer to a service of the network (`0x082099da`).
- **Files**, `15:`, with the phone's drive and the card's. State: the list that is shown at `0x042fd1d8`, its folder at `0x042fd1e4`, the copying or deleting in work at `0x042fd218`. Storage: the order of the files (item 0xd48).
  In the emulator the phone has neither drive, and window `15:0039` stops it (**observed**).
- **USB**: how full a drive is, `15:0013`.
- **GS Pay**, `04:`, with an applet of its own. It talks to its service by messages. State: the applet's object at `0x0430276c`, the banks at `0x0435f984`. Storage: items 0x2d4 and 0x2d5.

## Home

The home screen (window `0001`), the main menu (`0002`), Go to (`0003`), the locked phone (`0060`, `007d`), charging while switched off, and the pictures when the phone goes on and off.

- Window `0026`, once taken for the last screen before the phone goes off, is the picture of the **start**: it plays the start-up tone, and closing it opens the home screen. `002c` is the one that switches the phone off.
- **State:** the entries of Go to at `0x04304840`.
- **Storage:** what the arrow and side keys do (items 0x2bf, 0xd6f, 0xd71), the pictures of start and end (0xd6d, 0xd6e).

## Factory and engineering

Windows `0f:`, 27 dial codes and the engineering menu.

- **Ways in:** nothing opens the engineering menu, window `0f:0001`, on this phone; its items still work when a run opens it. The dial codes lead to a dozen windows directly. `#*8378#0#` opens the phone tests, and `*#87#` the aging test.
- **State:** the settings of item 0xd1c at `0x0431e760`; whether the tests run in a row at `0x04300e00` and their results at `0x04300e04`; the five times of the aging test from `0x04300e5c` on.
- **Storage:** items 0xd17 to 0xd30, most of them a switch each. Some switches have no reader that we found: 0xd30, and `0x042fb27a` in RAM.
- One window writes the IMEI (`0f:0046`), another shows it. Don't put their screens into a pull request.

## Shared

The windows that code makes and every application uses: notes (`0x0804d866`), questions and waits (`0x08005198`), the box for a number (`0x0804e3be`) or a text (`0x0804e04e`), choices, and the language.

## What the runs don't show

- A run shows that the function runs, and what it does first. It doesn't show every branch: with a real network or a card with files there would be more.
- STOPPED of the runs end with the phone stopping, because a window wants data that only its usual opener makes, or something this phone doesn't have. The column `shows` says how.
- What the network answers, buying a game and paying are read from the code only.
