# The core of the user interface

Every application of the Nokia 105 (TA-1423, Series 30+ / MOCOR) opens windows, puts
controls into them and waits for messages. This file is for whoever explains an
application next: what a window's function gets and returns, which messages come in
which order, which calls show a list, an edit box or a text, and the structures behind
them. What the windows of this phone are is in [INTERFACE.md](INTERFACE.md); which code
outside the core belongs to which application is in [MODULES.md](MODULES.md); numbers of
texts, pictures and fonts are in [RESOURCES.md](RESOURCES.md).

**Observed** means that a run showed it, and the example at the end can be run again.
**Inferred** means it is read from the code. The names are ours, in `symbols/`.

## What the core is

The core is in two halves. The lower one is in `kern`: applets, the stack of windows,
the queue of messages, the focus, and what makes a control
(from `0x04020484` and from `0x04037eb0` on, the modules `window` and `control`). It was at L2 before this file was written. The upper half is in `user`: what
the controls do, drawing, fonts, typing and the popups all applications share.

[ui-core.csv](ui-core.csv) draws the line through `user`: 71 stretches of code, each from
its first function to its last, 3,072 functions in all. `tools/below_l2.py --counts core`
counts them.

| `user`, inside the line | Functions | below L2 | L2 | L3 |
|---|---:|---:|---:|---:|
| before | 3,072 | 2,886 | 135 | 51 |
| now | 3,072 | 0 | 1,863 | 1,209 |

Why the line is there:

- **The linker keeps an object file together.** Functions of one source file are
  neighbours, so the parts are stretches of addresses and not a hand-picked list. A part begins
  and ends where the calls and the data that the functions share change.
- **The core's own tables lead in.** A part is inside if its functions are reached from the
  table of the 20 types of control (`0x0409a388`), the tables of a window's tags, the menus'
  tables by kind or the input methods' tables, or if `kern` calls them.
- **Two or more applications call it.** Popups for a question, a wait, a choice, a number, a
  password, a date, the volume and the SIM are used by many, so they are inside.
- **It knows no application's data.** What knows a message, a contact or a call is outside,
  even if it only draws.

Outside, though near: the functions for strings and file names, the window's function that
draws the battery's popup (`0x08005198`), the questions for a PIN, 1,188 jumps of at most 8
bytes from `user` to `kern` and `ps`, the compiler's helpers, and the JPEG decoder's entries.

The two largest parts are the engine that guesses words while one types (444 functions, module
`predict`) and the font engine (modules `font` and `text`): scripts with joined letters
take OpenType tables. An application never calls either; the edit box and `text_draw` do.

## The loop

Everything here runs in one thread, T_P_APP. Its function `0x0400f63c` sets up the
applications and then does this without end (observed: every scenario runs it; the order is
inferred from the code):

1. It takes messages from the queue of the interface (`0x040204b6`) until it is empty, gives each
   to its applet, window or control (`0x040206fa`), and brings the display up to date.
2. It waits for a signal of the operating system (`0x08014210`).
3. `0x04020824` sends the signal on by who sent it: the keypad's to `0x081e7bb8`, a timer's
   (0xe10c) to `0x081a170a`, the end of an animation (0xe10d), the system's (0xe1xx), and all
   others by a table of ranges to the application that asked for them.
4. If less than 5% of the heap is free, it ends applets that allow it (`0x040278ee`).

So a window's function never runs beside another one, and nothing is painted or handled
while it works. There are two ways to send a message:

| | |
|---|---|
| `0x0402072a` message_send | calls the receiver at once and gives back what it returned |
| `0x040207b0` message_post | puts it into the queue, with a copy of the argument |

## Applets, windows and controls

They form a tree (`0x081eb60e` and its neighbours). An **applet** has windows, a **window** has
controls and at most one child window at a time, a **control** can have controls inside:
an edit box has its input method, a text its scroll bar, a form its lines.

Each has a **handle**: a place in a table and a counter (`0x0403d148`), so the handle of
something closed stays invalid. Each window and most controls also have an **id**, module and
number ([INTERFACE.md](INTERFACE.md#ids)). Nearly every function takes either:
`0x04027b10` gives a handle back as it is and looks an id up. An applet can't have two windows with one id;
opening the second gives 0.

Windows lie over each other in the order of their **level**, 0 to 3, and in one level the last one
opened is on top. The one on top has the **focus** (`0x042fbeb8`), or its child has. Notes and popups
are ordinary windows that don't cover the screen: with flag 4, or a small rectangle, what is
below is painted first (`0x04027db6`).

## A window's function

    int function(window, message, argument)

- `window` is the window's **id** (observed), or its handle if the applet has flag 1
  (inferred, `0x04028674`).
- `message` is a number, below.
- `argument` depends on the message. For what a control says it is the address of two words:
  the control's handle and its id (observed; made by `0x04038172`). It is only good during the call.
- It returns 1 if it dealt with the message and 0 if not. That matters for keys: a key that
  nothing took goes on to the parent window and then to what the phone does by itself. For
  0xf021 to 0xf028 nobody looks at the result (inferred, `0x04020572`): a window can't refuse to
  open there.

A window can have a second function, a filter (`0x040293ce`), which sees each message first;
if it returns something other than 0, no one else gets the message.

What the window keeps for its function is the second argument of the opening call;
`0x0402905c` gives it back. The function frees it at 0xf022, with `0x04029072` if it came from
the heap.

### From opening to closing

Observed in the example at the end, message by message. "Function" is the window's.

**Opening** (`0x04029648`, or `0x0402729a` without a table):

| | Who gets it | Message |
|---:|---|---|
| 1 | the function of the window below, then its controls | 0xf023, 0xf034: the focus is gone |
| 2 | the new window's controls: status bar, soft keys, title, then its own | 0xf030: open |
| 3 | the function | 0xf021: **fill the controls here, and give one the focus** |
| 4 | the control that got the focus, then the function | 0xf032, then 3 |

The opening call returns before steps 2 to 4: for a window of its own 0xf021 goes through the
queue, for a child window it is sent at once (inferred, `0x0402843e`). The controls are there
after the call, but not open yet.

**Painting**, after an opening, when a window over it closes, or on request (`0x040280fc` goes
from the lowest window that shows to the top one):

| | Who gets it | Message |
|---:|---|---|
| 1 | function | 0xf027: painting begins |
| 2 | function | 0xf025: paint what isn't a control's |
| 3 | status bar | 0xf036; the function gets 0xe100 before and 0xe101 after it |
| 4 | the other controls, in the order they were made | 0xf036: paint |
| 5 | function | 0xf028: painting is done |

With the window's flag 8 the controls paint before the function gets 0xf025 (inferred). If
the screen was turned, 0xf026 comes between 1 and 2, with the direction, and all controls get
their other rectangle.

**Closing** (`0x040274b6`):

| | Who gets it | Message |
|---:|---|---|
| 1 | function | 0xf022: **free your data; the controls still have theirs** |
| 2 | controls, the inner ones first, the status bar last | 0xf031: close |
| 3 | the function of the window below, then its controls | 0xf024, 0xf035: the focus is back |
| 4 | the window below | painting, as above |

The timers and waiting messages of a window go with it (`0x04027ebc`). A window may close itself
while it handles a message.

### Keys

A key message is a kind and a key:

| Kind | | When |
|---|---|---|
| 0xfa00 | pressed | at once |
| 0xfe00 | again | while it is held, if the key repeats |
| 0xf100, 0xfc00, 0xf200 | held | after 0.5, 2 and 4 seconds |
| 0xfb00 | let go | |
| 0xfd00 | let go | after it was held for a while |

The keys (observed, each pressed on the emulated keypad):

| | | | |
|---|---|---|---|
| 0x01 up | 0x02 down | 0x03 left | 0x04 right |
| 0x05 call | 0x18 end | 0x1b select | |
| 0x16 left soft key | 0x17 right soft key: back | 0x08 to 0x10 the digits 1 to 9 | 0x12 the digit 0 |
| 0x11 star | 0x13 hash | | |

So 0xfa1b is the select key going down. Star and hash turn pages in lists and grids of icons.

The way of a key (observed for what the example does, inferred for the flags):

1. `0x081e7bb8` makes a key of the keypad's signal, `0x081e7964` sends it: first to the parent of
   the window in focus if that has the flag 0x80, to the window in focus, then to its parent
   (`0x040208a4`).
2. The window's filter.
3. The control in focus, then each control around it. An edit box puts its input method first.
4. The window's function: **only what no control took**.
5. An arrow that nobody took moves the focus to another control (`0x04020572`).
6. Else the phone does what the key does everywhere.

What follows a press (let go, held, repeated) goes to the control that got the press. Is
that window no longer on top, nobody gets it. So a window that opens at 0xe004 doesn't see
the select key being let go.

A control turns keys into what they mean. A window should answer these, not the keys:

| Message | From | |
|---|---|---|
| 0xe001 | all with soft keys | the left soft key |
| 0xe002 | all | back; an edit box only when it is empty, otherwise it deletes |
| 0xe004 | all | the select key |

### Other messages of a window

| Message | |
|---|---|
| 0xf020 | a timer ran out; the argument points to its number |
| 0xf02a, 0xf02b | yes and no of a question that was open over the window |
| 0xf040 | an animation is done |
| 0xf041, 0xf042 | the display lights up; it goes dark |
| 0xf045, 0xf044 | the key was pressed twice, or only once, while that was watched |
| 0xf011 to 0xf014, 0xf016 | only for an applet: started, ends, no longer the current one, the current one, on the way home |

## Controls

`0x04028ad0` makes a control from six words: its id (then nothing is made if the window
has one with it) or 0, the type, the window, the control around it or 0, the address of what
this type wants to know, and flags. It returns the object. A window's table makes them
with a tag each ([INTERFACE.md](INTERFACE.md#windows)).

The table `0x0409a388` has 20 types, 16 bytes each: type, name, size of the object, and its
functions. `0x04037eb0` finds the type there.

| Type | | Size | Module | Tells its window |
|---|---|---:|---|---|
| 0x3e8 | edit box | 0x3c8 | `edit` | 0xe030 the text changed, 0xe031 not everything fits |
| 0x3e9 | list | 0x2a4 | `list` | see Lists |
| 0x3ea | picture, animation | 0x3e0 | `picture` | 0xe070 decoded or failed, 0xe071 ran through, 0xe072 a new frame |
| 0x3eb | menu | 0x968 | `menu` | 0xe004 at an item without a group below |
| 0x3ec | message box | 0xc8 | `control` | |
| 0x3ed | progress bar, scroll bar | 0x104 | `progress` | |
| 0x3ee | text | 0x144 | `textbox` | 0xe0b0 a text that moves is at its end, 0xe0b1 moved |
| 0x3f0 | label | 0xc4 | `label` | |
| 0x3f2 | button | 0x144 | `button` | |
| 0x3f4 | icons in rows | 0x17c | `iconlist` | 0xe040 a text is wanted, 0xe041 and 0xe042 a picture, 0xe045 |
| 0x3f5 | rich text: texts, pictures, links | 0x11c | `richtext` | |
| 0x3f6 | tabs | 0x1e8 | `tabs` | 0xe0a0 another tab, 0xe0a1 and 0xe0a2 at an end, 0xe0a3 a picture is wanted |
| 0x3f7 | status bar | 0xac | `statusbar` | 0xe100, 0xe101 around its painting |
| 0x3f8 | soft keys | 0xe0 | `softkey` | |
| 0x3f9 | title | 0x154 | `title` | |
| 0x3fa | tip | 0xf8 | `tip` | 0xe0e0 which text |
| 0x3fb | input method | 0x4e0 | `input` | its edit box, not the window |
| 0x3fc | setting with its choices | 0xe0 | `setlist` | 0xe0f0 another choice, 0xe0f1 opens all |
| 0x3fd | form: controls below each other | 0x1f4 | `form` | 0xe060 which one has the focus |
| 0x3fe | drawn by the window | 0x90 | `control` | calls a function of the window |

**0x3f3, 0x3ff and 0x400 aren't in the table.** Their tags are read, but no control is made:
`0x04037eb0` returns 3 (inferred). No window of this phone has one.

Every type has the same functions, in this order in its table (offsets in bytes):

| | | | |
|---|---|---|---|
| 0x00 query | 0x04, 0x08 one user more, less | 0x0c open, 0x10 close | 0x14 **message** |
| 0x18 type | 0x1c, 0x20 handle | 0x24, 0x28 flags | 0x2c, 0x30 rectangle |
| 0x34, 0x38 layer | 0x3c to 0x44 state | 0x48 paint | 0x4c, 0x50 focus |
| 0x54 border | 0x58 fill | 0x5c, 0x60 font | 0x64 scroll bar |
| 0x68, 0x6c go round at the ends | 0x70 height | 0x74, 0x78 what shows | 0x7c cursor |
| 0x80 at an end | 0x84, 0x88 both rectangles | | |

The functions `control_…_by_handle` (`0x08195d98` to `0x08195e4c`) call these for any control:
its place, what shows of it, its layer, flags and fill.

Messages of a control: 0xf030 open, 0xf031 close, 0xf032 and 0xf033 it got or lost the focus,
0xf034 and 0xf035 its window lost or got it back, 0xf036 paint, and the keys. A control with
the flag 0x80 is hidden: it isn't painted and can't have the focus.

## Lists

What an application does, observed in the example:

| When | Call |
|---|---|
| in the table | tag 0xf008: kind, id |
| 0xf021 | `0x0819cbc0` list_lines_max_set(control, count, 0), before any line |
| | one call for each line, below |
| | `0x0819d0bc` list_index_set(control, line), if it isn't the first |
| | `0x04028e7a` window_focus_set(window, control) |
| 0xe004 or 0xe001 | `0x0819cfe6` list_index_get(control) gives the line, from 0 on |
| 0xe002 | `0x040274b6` window_close(window) |

There are 31 ready calls for a line (`0x08223872` to `0x082250d6`, module `list`). The usual ones:

| | |
|---|---|
| `0x08223872` list_line_text_add | (control, text, left, middle, right): a text of the resources and the three soft keys |
| `0x0822398c` list_line_string_add | (control, *text, length, left, middle, right): a string |
| `0x08223b7a` list_line_icon_string_add | the same with a small picture |
| `0x08224278` list_line_picture_strings_add | a picture and two strings, as for files and messages |
| `0x08224840` list_line_value_add | a setting and its value below |

A soft key that stays empty has the text 1 of the common module (0x4000, 1). The list
copies strings, up to 255 characters, so the caller's can go (inferred, `0x08197f98`).

The kinds: 0 plain, 1 one line can be marked, 2 several can, 3 the usual one. For marks:
`0x0819cf82` list_marked_indexes_get, `0x0819d20a` list_marks_all_set.

What a list tells its window, besides 0xe001, 0xe002 and 0xe004:

| Message | |
|---|---|
| 0xe014, 0xe012 | down: to another line, or to the last one (observed) |
| 0xe015, 0xe013 | up: the same, and the first one |
| 0x30 | it moved, for a form around it (observed: the window gets it too) |
| 0xe01a | a line's contents are wanted: answer with `0x0819ccec` list_line_content_give |
| 0xe01b | a line's picture is wanted: answer with `0x0819cf00` list_line_picture_give |
| 0xe01c, 0xe01d, 0xe024 | marks: all, one, the only one |
| 0xe025 | may this line be marked; the answer goes into the same words |
| 0xe017 | which characters to pick out, for a search |

Long lists, as that of the messages, add lines without contents and answer 0xe01a and 0xe01b for
those that show.

A **line** is 0x14 bytes: style, group, flags (at 8), and the address of the contents (at 0xc).
The contents are 0xcc bytes: six parts of 0x20, each with a value, a length, and its kind at 0xc
(1 and 2 a text's number, 3 a string, 4 a picture, 5 a file, 6 data, 7 per cent), and fonts at 0x18 and
0x1c; then the three soft keys at 0xc0. A style says where the parts go
([INTERFACE.md](INTERFACE.md#looks-of-lists)). In the list each line has 0x3c bytes: style at 0x20, flags at
0x28 (1 marked, 8 can't be marked, 0x40 grey, 0x80 a title that is skipped), contents at 0x2c, a word of the
application at 0x30, its place at 0x34 and height at 0x38 (inferred).

## Menus

A menu of a group needs no calls: tag 0xf003 or 0xf004 with the group and the control's id
([INTERFACE.md](INTERFACE.md#menus)). It opens the groups below by itself, and goes back out of them with
the back key. The window gets 0xe004 for an item without a group and 0xe002 from the first
level. `0x080090f6` says which group and item it is on.

Without a group: `0x08009394` menu_create_empty and `0x0800941e` menu_item_add for each item, and
`0x08009544` for the id of the one it is on. `0x08009b5a` greys an item of a group, `0x08009bae`
hides one, `0x08009c5c` changes its text.

A kind of menu has its own table of functions: 1 and 2 fill the window like a list, 3 and 9 are the
main menu's grid, 6, 7, 8, 0xb and 0xc pop up over the window (inferred).

## Edit boxes

| When | Call |
|---|---|
| in the table | a tag for the kind, below: most characters, id |
| 0xf021 | `0x0401f2ec` edit_text_set(control, *text, length), if there is a text already |
| | `0x0401f84c` edit_input_methods_set(control, allowed, first): a bit for each method |
| | `0x0401fac6` edit_title_use_set: the method and the room left in the title |
| | `0x04028e7a` window_focus_set(window, control) |
| 0xe030 | the text changed (observed for each letter and each one deleted) |
| 0xe004 or 0xe001 | `0x0401f218` edit_text_get(control, *{address, length}) |
| 0xe002 | back in an empty box: close |

`edit_text_get` gives the address **inside** the box, 16 bits a character and without a 0 at the end:
copy it before the window closes.

| Tag | Kind | | Tag | Kind | |
|---|---:|---|---|---:|---|
| 0xf009 | 1 | text | 0xf00e | 7 | a date |
| 0xf00a | 2 | a phone number | 0xf00f | 8 | a time |
| 0xf00b | 4 | digits | 0xf013 | 9 | four numbers with dots |
| 0xf00c | 5 | a password | 0xf010 to 0xf012 | 10 to 12 | `0x0401d026` stops the phone for these |
| 0xf00d | 6 | a list of numbers and names | | | |

The tags from 0xf00e on have only the id, and 0xf00d has two counts before it (inferred). Dates and times
have calls of their own (`0x081de3fe`, `0x081de430`, `0x081e06f8`, `0x081e072a`).

**The input method** is a control inside the box (type 0x3fb) that is made when the box first
gets the focus (observed). It gets each key before the box does and gives characters back with
the messages 0x70 to 0x7d. There are three families, each a function that takes commands (1 a message, 2 paint, 3
forget, 4 finish, 5 another method, 9 the text changed):

| | |
|---|---|
| letter by letter | `0x080e90cc` |
| words guessed from the keys | `0x08218bd6`; the engine is the module `predict` |
| Chinese by sounds or strokes | `0x080a10b4` |

The hash key goes to the next method (`0x080492d2`), star held down opens the window with the signs
(`0x0809ed24`). An application only says which methods are allowed.

## Texts

For a text to read: tag 0xf007 with an id, and at 0xf021 `0x081a0b7c` textbox_text_set(control, *text,
length, paint). It copies the text, makes lines and a scroll bar, and scrolls by itself (observed).
`0x081a0d96` sets font and colour, `0x081a0dae` how it is aligned. It finds numbers and addresses
in the text if the word at 0x128 asks for that.

For one line that stays: a label (`0x08007af8`). For texts and pictures in one flow, as a
message: rich text (`0x0805f4ca` adds a part).

## Popups

These open a window of their own; the caller gets the answer in a function or as a message.

| | |
|---|---|
| `0x081d88f8` note_show | a text and a picture for three seconds, or until a key |
| `0x08189b06` popup_ask_open | a question. The window below gets 0xf02a or 0xf02b, or the function given gets the keys |
| `0x08189ae0` popup_wait_open, `0x0818994a` | something takes a while; closes it |
| `0x0818a1f6` popup_progress_open | the same with a bar |
| `0x080a2f66` choice_open | a list of texts. Each line has its own function for the select key, the left soft key and back |
| `0x0804d3c6` password_number_box_open | a code of digits |
| `0x080a662c`, `0x080a6664`, `0x080a667e` | a date, a time, minutes and seconds |
| `0x0821f20c` sim_choice_open | which SIM |
| `0x081d3b50` volume_open | the volume |

The function given to `popup_ask_open` and to a note is one like a window's; it is asked first
(inferred, `0x08005198`, `0x0804d866`).

## Drawing

A window that draws by itself does it at 0xf025, with these. A **layer** is two words, display and number;
`0x08054704` gives its memory. A **rectangle** is four halfwords: left, top, right, bottom, both ends
inside. It is passed as two words or by its address. Colours have 16 bits (5, 6, 5).

| | |
|---|---|
| `0x0401aef8` rectangle_fill | (*layer, left top, right bottom, colour) |
| `0x08054e7e` border_draw | a border in one of four forms |
| `0x0401c18e` image_id_draw | an image by its number |
| `0x08057336` text_draw | (*layer, *rectangle, *clip, *{text, length}, *style, flags, bold) |
| `0x080578d0` text_draw_from | one line from a point on |
| `0x08054c5a` text_width_get | (*text, length, font, gap): how wide, without drawing |

All of them cut to the layer and note what changed; the display gets it when the message is done.

A **text style**: font (0), colour (4), gap between lines (6), align (8), direction (0xc), gap between characters (0x1a),
and the address and number of stretches with a look of their own (0x20, 0x24). Flags: 0x10 several lines, 0x1000 ends in
three dots if it is too long. A **fill** is four words: kind (0 what is below, 1 a picture, 2 a colour), form, picture and
colour. `0x040380d4` and its like take one.

A **font** is a number; `0x08006e6c` gives its height in dots. From `text_draw` a text goes through
`0x080566f0` (lines) and `0x080560f6` (one line) into the font engine: it splits the line into runs of one script and
direction (`0x08256ecc`, `0x080f8a90`), makes glyphs (`0x080f896c`, joined by the OpenType tables of the script's font) and draws them
(`0x0810264c`). What it needed is kept for the next time.

## Timers

`0x081a16a8` ui_timer_start(window or control, ms, periodic, two words) gives a number; the window
or control gets 0xf020 with it. `0x081a16e4` stops it. There are 32 places (`0x0432b424`); the numbers 1
to 13 are the phone's own. One that isn't periodic is gone when it ran out, and all of a window go with the window.

## Structures

A window's info, 0x70 bytes, at 0xc of its node (inferred from what sets and gets each):

| Offset | | Offset | |
|---:|---|---:|---|
| 0x00 | its function | 0x25, 0x26 | it was on top; it was painted |
| 0x04 | its filter | 0x28, 0x2c | directions allowed; the one it has |
| 0x08, 0x0c | the two words kept for the function | 0x30 | its layer |
| 0x14 | level | 0x34 | flags |
| 0x18 | handle | 0x38 | a word of its table; `0x04029406` gives it |
| 0x1e | open | 0x3c | rectangle now |
| 0x1f | it got 0xf021 | 0x4c, 0x54 | rectangle upright, on its side |
| 0x20 | being closed | 0x64 | id of its soft keys |
| 0x21 | being painted | 0x68 | id of its title |
| 0x22, 0x23 | has a status bar, a tip | | |

The node, 0x34 bytes: handle (0x4), applet (0x8), info (0xc), id (0x10), child window (0x14), control in focus
(0x18), controls (0x1c).

Flags of a window: 4 what is below shows, 8 controls paint first, 0x20 a layer of its own, 0x40 a child doesn't
share its focus, 0x80 its keys come before the child's, and bits 28, 29 and 30 a status bar, a title and soft keys that
aren't controls.

The first bytes of every control: functions (0x0), type (0x4), users (0x8), handle (0xc), state (0x10), rectangle (0x14),
what shows of it (0x1c), layer (0x24), rectangles for both directions (0x2c). What follows is each
type's own; the rows of its module name the offsets.

## The example

    .venv/bin/python -I tools/uiwindow.py [--log] [--screens DIR]

starts the phone in the emulator and opens three windows that the firmware doesn't have: a list with three
lines, an edit box, and a text. Their tables and texts are ours, in memory that the firmware
gave; their function is the one in the script, called by the firmware like any other. Keys come from the
emulated keypad. It checks that

- the messages come in the order given above, for the windows and for their controls: 174 in all;
- the list has three lines, is on the first, and says 1 and then 2 when a line is chosen;
- the keys 2 and 3 type `ad`, and back deletes both letters and then leaves;
- all three windows are closed at the end, and the home screen has the focus again.

`make interface` runs it. `--log` prints each message, which is a quick way to see what a call
does: add the call to the script.

## Not known

- What the control types 0x3f3, 0x3ff and 0x400 were, and the edit boxes 10 to 12: only their tags are left.
- The words of the prediction engine's state that no path of its code explains; its rows name them by offset.
- 1,863 functions of the core are at L2: no run of ours executes them, or a run shows too little of what they do. Most are
  scripts the phone has no text for, and Chinese input.
