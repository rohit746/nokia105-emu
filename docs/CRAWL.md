# The menus, gone through by a crawler

`tools/crawl.py` goes through the phone's menus by itself, in the emulator: it presses keys, recognises
the screens that it has seen, and notes for each path the screen that it comes to and the functions that
run. It ticks off the menu items, the lines of lists and the dial codes of
[INTERFACE.md](INTERFACE.md). `docs/crawl/` says for each of them the way there, or why there is none.

```sh
make crawl            # part of make test: some of the paths again, and the reasons against the code
make crawl-all        # all of it, and docs/crawl/ written again
.venv/bin/python -I tools/crawl.py show used "select; select; right select" --picture out/inbox.png
```

The phone has nothing of its owner. What is stored on it, its card and its network are made up
([RECORDS.md](RECORDS.md), [SIM.md](SIM.md), [NETWORK.md](NETWORK.md)). The entries that reset or erase the phone are
chosen too, each in a copy that is thrown away. The dump is only read, and each run checks that. Nothing of
`docs/crawl/` is a text or a picture of the phone; screens that `show` saves stay with you.

## In short

| | In the tables | Reached | Not, with the reason |
|---|---:|---:|---:|
| Menu items | 786 | 129 | 657 |
| Lines of lists that carry a function | 151 | 141 | 10 |
| Dial codes | 86 | 81 | 5 |

Of the menu items 306 are in menus that no window shows, and 140 in windows that no code leads to.

The crawl ran 14,406 of the 25,594 functions of the build it was mapped with, 7,399 of them in none of the scenarios of `tests/regress.py`, which run 7,035. In
about 34,500 steps it found 1,452 places with 288 windows in front.

`docs/crawl/`:

| | |
|---|---|
| `reached.csv` | every item, line and code: the start and the path that chose it first, or the reason |
| `barriers.csv` | the reasons, each with its evidence |
| `places.csv` | every place found: the shortest path, the windows, what the one in front holds, how many functions ran in the last step and how many of them in none before |
| `functions.csv` | those functions, by the step that ran them first |

## How it goes

**A place** is the window in front with what it holds, and the entry of the window below that opened it. The
crawler reads that from the RAM, where the firmware keeps an object for each window and control
(`tools/screens.py`): the group of a menu and which of its items show, the texts of a list's lines by their
numbers and the functions kept with them, whether a box is empty, the soft keys. So a clock, a picture that
moves or the place of the cursor makes no other place, and neither does how much is stored. What lies deeper
doesn't count: a question about a contact is the same wherever the contacts were opened.

**A step** is an entry chosen, which the crawler goes to with the arrow keys, or another key. After
it the phone goes on until its screen stays the same, 6 s at most. An empty box gets something typed first. On the home screen
the keys are also held long, and every dial code is dialled, with and without the green key.

**The order** is by the number of steps, so the first path to a place is a shortest one. For
each place a copy of the started phone, a process of its own, goes there; for each step from there that one is copied
again. Copies run side by side, but what they find is put together in a fixed order, so two crawls find the same.
`crawl.py same DIR` compares them.

**The starts**, since not everything shows on a phone without a card:

| Start | | First to reach |
|---|---|---:|
| `bare` | no SIM card, nothing stored; every dial code | 230 |
| `card` | a SIM card in a network, nothing stored; every dial code | 39 |
| `used` | that, and something of every kind stored | 55 |
| `no coverage` | the card without a network | 2 |
| `other look` | the main menu's other look, which only an AT command for tests sets | 16 |
| `headset`, `memory card`, `computer` | one of these is plugged in | 6 |
| `games` | the four games on trial are bought | |
| `PIN`, `called`, `calling`, `message`, `flash message`, `contact card`, `alarm`, `test code`, `charging`, `low battery` | something happens | 3 |

`tools/starts.py` has them.

A later start looks at a place that one before it saw only for what may lead on, and one in which
something happens, a call, say, not at all.

## Why the rest can't be reached

| Reason | Items, lines, codes | |
|---|---:|---|
| `no-window` | 306 | no window shows the menu ([INTERFACE.md](INTERFACE.md#menus)) |
| `nothing-leads-there` | 140 | nothing that the code calls or names opens the window: most are in the chip maker's engineering menu, the others in its older calendar and broadcasts |
| `not-in-the-main-menu` | 117 | only an entry of the main menu leads there that this phone's order of it doesn't have: the older settings, security, call log and SOS menus and the file manager |
| `no-options-in-a-box` | 66 | the options of a list of messages, which this phone has only while one is read |
| `no-pushed-messages` | 36 | notes about picture messages and messages with a link: the phone knows no port for them |
| `centre-note` | 22 | an older note about the message centre that nothing opens |
| `touch-screen` | 27 | a pen on the status bar |
| `second-call` | 15 | two calls at once: **the made-up network** has one at a time |
| `samples-off` | 15 | recording of radio samples, which only the engineering menu switches on |
| `second-card` | 7 | **the emulator** has no second SIM card |
| `hidden-always` | 4 | the phone hides the entry each time |
| `shadowed-code`, `letters` | 5 | another code comes first, or it can't be typed |
| `always-kept` | 2 | a question that a setting nobody can change answers |
| `other-language` | 2 | the lunar calendar |
| `service-numbers` | 1 | **the made-up SIM card** has none |

An item has more than one reason when several ways to it are closed, so the numbers add up to more. Only the
23 in bold would be reachable on a real phone.

These aren't guesses from not having found a way. `tools/reach.py` takes who calls or names which function
from the code, and goes back from the window of each item that wasn't reached to functions that ran.
`barriers.csv` has the steps that nobody can take, with the reason. A way without such a step is an
error, and `make crawl` looks for one each time. What that can't see is a function whose address
comes from a computation.

Every reason was looked at a second time in another way: by a search of the firmware's bytes for each mention of a menu or a
window, by the ledger's account of the functions, and for what was said to be hidden by trying to see it. One was wrong that
way, and one menu, Snake's, had been missed.

## Functions

`docs/crawl/modules.csv` has for each module of the ledger how many functions it has, how many of them run in the scenarios, and how many more in
the crawl. The modules with the most added:

| Module | Functions | In the scenarios | Added |
|---|---:|---:|---:|
| contacts | 696 | 40 | 503 |
| messages | 795 | 101 | 470 |
| settings | 914 | 103 | 448 |
| layer1 | 777 | 177 | 355 |
| sim | 850 | 145 | 311 |
| rrc | 611 | 113 | 259 |
| call | 426 | 28 | 244 |
| voice | 287 | 2 | 210 |
| sms | 311 | 57 | 159 |
| input | 305 | 56 | 147 |

Six modules ran nowhere: `gzip`, `i2c`, `jpeglib`, `pwm`, `setlist` and `tip`. `docs/tracks.json` counts only the scenarios, as before.

## What the crawl showed of the emulator

No step ended in a fault, an assertion or a wait without an end. The only ends were the phone switched off by the red key, and its
restart after `*#7370#` has reset it. What the emulator lacks for more is above: a second card, a second call, numbers of services on the card.

`#*8378#47276#`, which ended in an assertion before the phone had calls, doesn't any more.

## Not done

- One key at a time, and none while a screen still changes, so nothing that needs speed: the games are started and left.
- A place is looked at once. What only changes there after something else was done, and shows neither in its window nor in
  the one below, is missed. Where that was seen, there is a start for it.
