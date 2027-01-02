# The tables of the Series 30+ interface

What the Nokia 105 (TA-1423, Series 30+ / MOCOR) shows and what its keys do is
mostly in tables: a window is a
stream of tags with the address of its function, a menu a table of items, a dial
code a line with a number. This file says how they look, what reads them and
where they lead. What the windows have in common, their messages and the controls, is in
[UI-CORE.md](UI-CORE.md). `docs/interface/` has what is in them, and `tools/interface.py
check` (`make interface`, part of `make test`) compares that with your dump.

"Observed" means that the bytes or a run show it. The rest is read from the code
(**inferred**); what an item or a window leads to always is. Texts, pictures and
colours are numbers here ([RESOURCES.md](RESOURCES.md)): none of the phone's texts
are in this repository. The names of the handlers are ours, in `symbols/`.

## In short

| | Tables | Entries | With a function | Of them named | Built again, byte for byte |
|---|---:|---:|---:|---:|---:|
| Dial codes | 2 | 65 | 65 | 65 | 2 of 2 |
| Handlers of the windows' tags | 3 | 82 | 82 | 82 | 3 of 3 |
| Windows | 543 | 543 | 541 | 541 | 543 of 543 |
| Menus: groups | 13 | 200 | | | 13 of 13 |
| Menus: items | 197 | 786 | 472 | 472 | 197 of 197 |
| Lists: lines and shortcuts | 6 | 60 | 60 | 60 | 6 of 6 |
| Applets | 8 | 4 | 4 | 4 | 8 of 8 |
| Looks of lists | 46 | 234 | | | 46 of 46 |
| Windows that code makes | | 43 | 37 | 37 | |
| List lines that code adds | | 91 | 91 | 91 | |
| Dial codes that code compares | | 21 | 21 | 21 | |

`tools/interface.py counts` prints this table. An item of a menu has no address of its
own: the window's function asks which item the menu is on, so its handler is the
function that tells it from the others. The items without one are those of
menus that no window shows (306) and 8 that their window never asks for. Two
window tables have no function because they only add controls to the
calculator's window.

## From Python

```python
import sys; sys.path.insert(0, "tools")
import interface

ui = interface.load()               # needs no dump
ui.windows[0x51]                    # the rows of a window: function, title, soft keys, menus, who opens it
ui.items[interface.number("26:0004")]       # the items of a menu: text, soft keys, where they lead
ui.lines[interface.number("12:00d3")]       # the lines of a list and the function of each
ui.leads(0x51)                      # the windows that a window leads to
ui.names[0x080e995a]                # the name of a function
```

`tools/interface.py window 0x51` prints the same for people. The files:

| | |
|---|---|
| `windows.csv` | a row for each table, then for each window that code makes: id, function, title, soft keys, menus, controls (type and id), who opens it, what its function opens, and in `reached` what keeps it from being seen |
| `menus.csv` | a row for each item: texts, icon, submenu, the windows that show it, the function that tells it apart, and the windows and functions it leads to |
| `lists.csv` | the lines of lists that carry a function, from tables and from code |
| `dial-codes.csv` | what one dials, and the function that does it |

`tools/uitables.py` has the format of each table, with `read` and `pack`.

## Ids

An id has the module in its high half and a number in the low one, as the numbers
of the resources do. Here and in the files it is written `26:0001`, both parts in
hexadecimal, and without a module just the number: `0051`. Windows,
controls, groups of menus and items each count for themselves.

## Dial codes

After each `#` the dialer looks for what was typed in the first of these tables
(`0x040353f6`), and for `*#06#` and the PIN codes. The call key goes through all of it, in
`0x08014554`, in this order:

1. `0x0818d1d0`: 31 records of 16 bytes at `0x08115c70`: the address of the code's
   text, its number, a number of its kind, and a function. `0x0818d2a2` then calls the
   function of the first record with that number. During a call it takes number 8 only,
   which no code has. What the kind is for is not known. One entry stands for codes with a
   password (`0x08040184`); as it is written there, with letters, it can't be typed.
2. `0x0818d14a`: 34 records of 8 bytes at `0x08115e60`: a text and a language, which
   `0x0818d1a4` sets. **Two of the 34 do**, 1 (English) and 6 (Hindi). `0x0818f560` says no to 29,
   13 of which have 0x5b in place of a language, and the phone says so. The other three
   are all `*#0000#`, which the first table has too, so Urdu, the only one of them that the
   phone has, can't be set by a code.
3. Codes that code compares by itself. `*#7370#` is one, but the first table has it
   already, with another function. `*#236452187#` calls `0x08229ca2`, which does nothing.

With those that the dialer compares, 21 codes in 9 functions aren't in a table: `*#06#`
counts twice, here and in `0x0403571c`, and `0x0403546e` knows four beginnings, for changing and
unblocking the PINs.

## Windows

`0x04029648` and eight other functions take the address of a window's table. `0x081ac038`
reads it: words of 32 bits, a tag and then as many words as the tag has, up to the tag
0xf029 or 0xefff. Seven tags it reads itself; for the others three tables have a
function and the number of its words:

| Tags | Table | |
|---|---|---|
| 0xf000 to 0xf028 | `0x0829c7e0` | what windows consist of |
| 0xf100 to 0xf115 | `0x082c3f8c` | controls inside a form, whose id is the last word (0xf10e has another word after it) |
| 0xe000 to 0xe014 | `0x0829c928` | older ones, most of them controls at a fixed place: the first four words are the rectangle |

The tags that aren't controls:

| Tag | Words | |
|---|---:|---|
| 0xf000 | 1 | the window's level, 0 to 3 |
| 0xf001 | 1 | its function |
| 0xf002, 0xe001 | 1 | its id |
| 0xf015, 0xe004 | 1 | its layer |
| 0xf018, 0xe002 | 1 | flags |
| 0xf01d | 0 | a status bar |
| 0xf01e, 0xe005 | 3 | the texts of the left, middle and right soft key |
| 0xf01f, 0xe003 | 1 | the title's text |
| 0xf020 | 1 | a word kept at 0x38 of the window, for its function (`0x04029406` gives it) |
| 0xf021 | 0 | a tip |
| 0xf027 | 0 | no status bar |
| 0xf028 | 1 | which directions of the screen it can have |

The controls, by the type that `0x04028ad0` gets (observed: `check` follows each tag's
function to that call):

| Type | | Tags |
|---|---|---|
| 0x3e8 | edit box, of fifteen kinds | 0xf009 to 0xf013, 0xf101 to 0xf108, 0xf113 to 0xf115, 0xe007 to 0xe00c |
| 0x3e9 | list | 0xf008, 0xf110, 0xe006 |
| 0x3ea | picture | 0xf014, 0xf109, 0xe00f |
| 0x3eb | menu, from a group | 0xf003, 0xf004, 0xe013, 0xe014 |
| 0x3ec | message | 0xf005 |
| 0x3ed | progress | 0xf006 |
| 0x3ee | text | 0xf007, 0xf100, 0xe00e |
| 0x3f0 | label | 0xf016, 0xf10a, 0xe00d |
| 0x3f2 | button | 0xf017, 0xf10b, 0xe010 |
| 0x3f3 | nothing: no such type | 0xf019, 0xf10c, 0xe011 |
| 0x3f4 | icons in rows | 0xf01a, 0xe012 |
| 0x3f5 | rich text | 0xf01b |
| 0x3f6 | tabs | 0xf01c |
| 0x3f8 | soft keys in a form | 0xf111 |
| 0x3fc | setting | 0xf022, 0xf10d |
| 0x3fd | form | 0xf023, 0xf10f |
| 0x3fe | drawn by the window | 0xf024, 0xf10e |
| 0x3ff, 0x400 | nothing: no such types | 0xf025, 0xf026 |

The type decides which functions a control has, by the table of 20 types at `0x0409a388`. 0x3f3,
0x3ff and 0x400 aren't in it, so `0x04037eb0` makes nothing for them, and no window here has their
tags. The table has four types more: 0x3f7 is the status bar (0xf01d), 0x3f9 the title (0xf01f),
0x3fa the tip (0xf021), and 0x3fb the input method that an edit box makes for itself. The soft
keys outside a form (0xf01e) are 0x3f8 too.

There is no list of the windows. `tools/uitables.py` takes every stream of known tags in
kern, `kern_data` and user that ends, has an id and has a function in code; the check
that this is no accident is that each is also handed to one of the nine functions
or named by code, but for the 23 below.

**What leads nowhere.** Nothing opens 23 of the tables, and 40 more are only
opened by functions of those. Among them are the engineering menu (`0f:0001`) and
what is behind it, such as the windows for SSP (`0x08040ad0`) and BQB (`0x08040ad4`), whose
functions do nothing. "Nothing" means that no function of the build that `make tracks` makes
has the table's address and hands it on; a function that the build misses would be
missed here too. Many functions are called `…_old_…`: they are of the chip maker's own
interface, and their texts are empty on this phone.

### Messages

A window's function gets (window, message, argument);
[UI-CORE.md](UI-CORE.md#a-windows-function) has all of it. The ones that matter to where a
key leads:

| Message | |
|---|---|
| 0xe001 | the left soft key |
| 0xe002 | back |
| 0xe004 | an item was chosen with the select key |
| 0xfa16, 0xfa17, 0xfa1b | the three keys themselves, when no control took them |

## Menus

`0x08000a0c` keeps the address of a module's table of groups; 13 modules have one.
`0x08000a22` finds a group by its id: the module, and the place in its table. A table has no
count. The end is where a record can't be a group any more: its title has to be a
text's number, its pictures its module's or the common one's.

A group, 28 bytes: the items' address, a style from 0 to 11, the title, three pictures, the
number of items (16 bits), and 16 bits that are 0 in all.

An item, 40 bytes:

| Offset | |
|---:|---|
| 0x0 | its id |
| 0x4 | 0 in all |
| 0x8, 0xc, 0x10 | the texts of the soft keys while the menu is on it |
| 0x14 | its text |
| 0x18, 0x1c | a picture, an icon |
| 0x20 | 0 in all |
| 0x24 | the group it opens, or 0 |

`0x080090f6` tells a window's function which group and item its menu is on. 95 of the 200
groups are in no window that a table or `0x0825a748` makes, and no item of a group that
is leads to them.

## Lists

Settings and the like aren't menus but lists (0x3e9) whose lines carry a function.
Five tables in initialised RAM have such lines, 20 bytes each: a function that says whether
to show the line, a picture, a text, a word that is 0 in all, and the function to call. A
word 0xff ends the table. Code adds 91 more lines one at a time, with `0x0819d372` for the
function. The Go to list has its own table of 28 pairs, text and function, at `0x04304840`,
of which `0x08220070` shows those that the user picked.

## Applets

`0x08000eac` keeps a module's classes: the address of the records and how many. Four modules
have one each. A record has the applet's id, its name, the size of its object and the function that
makes it. `0x040278b8` finds it.

## Looks of lists

These tables have no functions; `symbols/theme.csv` names their readers.

| Table | Entries | |
|---|---:|---|
| `0x04096618` | 55 | numbers of colours in the resources |
| `0x040972c8` | 41 | styles of an item, 64 bytes: the kind of text and flags for each of six places, a layout, the place whose text scrolls, the one that may take more lines |
| `0x04097d08` | 41 | a word of flags for each style |
| `0x040971a8` | 36 | for each layout two addresses: when the list isn't on the item and when it is |
| the 41 layouts these point to | 41 | 66 bytes: the height and eight rectangles |
| `0x04097dac`, `0x0409719c` | 11, 10 | colours, and fonts by the kind of text |

## How the leads are found

`tools/uiflow.py` follows the code of a function on every path, with what is known of the
registers and the stack, and notes the calls. For an item it answers `0x080090f6` with
the item's ids and keeps the calls that come after the code compared them. So:

- an item can have more windows than the phone would open in one state;
- a window that opens later, from a timer or an answer of the network, isn't a lead of the item;
- calls through pointers in RAM aren't followed.

`calls` leaves out functions of the modules that only draw, keep or copy.

## Against the emulator

`tools/uirun.py` starts the phone, then opens a window, dials a code or chooses an item in a copy
of it, and looks whether the function that the tables name runs. Nothing touches a phone.

| | Tried | The named function ran | The phone stopped |
|---|---:|---:|---:|
| `windows` | 541 | 541 | 21 |
| `codes` | 80 | 80 | 0 |
| `items` | 409 | 345 | 11 |

- The windows get none of the data that their opener would hand them, which is why 21 fail
  after their function has begun. That it is called shows that the table is a window
  and which function is its own, not that the name is right.
- The 64 items that don't get there need a file, a SIM or an entry. What the phone's own menus reach, and why not the
  rest, is in [CRAWL.md](CRAWL.md).
- The language codes: 0x0818d1a4 runs for all; only 1 and 6 change the byte at `0x042fa1cc`.

## Not known

- The words marked so above.
- Names at L1 say what a window is for by its texts and calls. The details of these functions
  haven't been read.
- The id of 16 and the function of 6 of the 43 windows that code makes, which are computed:
  the columns are empty.
