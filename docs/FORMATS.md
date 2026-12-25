# The data formats

[formats.csv](formats.csv) lists every format of data that the firmware of the Nokia 105
(TA-1423) keeps or reads, and says of each whether we can read it and make it again. The
track "Data formats" on the progress page is the share of them that counts as parsed.
`make formats`, a part of `make test`, checks the list.

## In short

| | Formats | Parsed | Raw | Only read | No parser | Standards beside them |
|---|---:|---:|---:|---:|---:|---:|
| The flash | 14 | 14 | 0 | 0 | 0 | 0 |
| In the program | 16 | 16 | 0 | 0 | 0 | 0 |
| The resource image | 22 | 22 | 0 | 0 | 0 | 7 |
| The storage | 134 | 94 | 14 | 0 | 26 | 0 |
| Files | 9 | 8 | 1 | 0 | 0 | 4 |
| **All** | 195 | 154 | 15 | 0 | 26 | 11 |

`tools/formats.py counts` prints this table.

## What counts

A row is a **layout**, not a place. 2,000 contacts are one format, and so are the settings that
are one number each. The columns:

| Column | |
|---|---|
| `format`, `area` | our name for it, and where it is: `flash`, `program`, `resources`, `storage` or `files` |
| `leads` | what is in this format: `flash:` a range of [flash-map.csv](flash-map.csv), `resource:` a type or part of the resource image, `picture:` a kind of picture, `table:` a class of `tools/uitables.py`, `dsp:` a part of the DSP's image, `item:` items of [nv-items.csv](nv-items.csv), and for files the functions that open them |
| `code` | the functions that read or write it; of an item `nv-items.csv` has them |
| `state` | see below |
| `parser`, `test` | what parses it, and a test of that with made-up data |
| `open` | what isn't understood; for a record in the storage, its unknown fields as [records.csv](records.csv) has them |

| State | | Counted |
|---|---|---|
| `parsed` | a parser takes it apart into fields, builds the same bytes again, and a test shows that | as parsed |
| `raw` | a parser gives the bytes back, but most of them only as they were | yes |
| `read` | a parser takes it apart, and nothing builds it | yes |
| `none` | no parser | yes |
| `standard` | known outside this firmware, such as JPEG or MIDI. The firmware's own wrapper around one is counted | no |
| `no format` | code, erased bytes, and copying files whatever is in them | no |

A field whose name starts with `unknown` tells nobody what is in it. So a record counts as
parsed only when the fields that say what they are take at least half of its bytes:
`tools/formats.py` works that out from `records.py`. Of the profiles, for one, 528 of 616
bytes are unknown, which makes them `raw`, although 88 bytes are known well. An item
that nothing reads is in the list too: the phone has it, so it has some format.

## What is in the list, and what isn't

The check needs all of these to lead to exactly one row:

- the ranges of the flash;
- the types and parts of the resource image and the kinds of its pictures, with those that the
  decoder takes and the image has none of;
- the records that describe the interface, and the DSP's image, which is a stream in the
  kernel;
- the items of the storage that the phone has or that a function reads or writes. The
  others hold nothing;
- the functions that open a file, on a card or in the phone's own memory. The check looks for
  their calls in the firmware (inferred), so one that is missing in the list is found.

Not in it, because they aren't kept anywhere or belong to another track:

- what goes over a wire or the air: the SIM card's files, AT commands, the diagnostic
  packets, the messages between tasks ([MESSAGES.md](MESSAGES.md)), the DSP's shared memory;
- constants that only their own function uses, which are part of the code.

## The firmware's image

`tools/flashimage.py` takes everything in front of the storage apart and builds it again, byte for
byte (`make image`): the headers, the tables, both compressions and the containers. Sizes and
places are worked out anew, so a page of `user` or a resource can be changed and what is behind it
moves. The signature is the one thing that it can't make.

**The LZMA streams come back as they are.** All 1,293 pages, the kernel and the DSP's programs
are what the LZMA SDK 9.20 gives with its usual settings: 32 for a match that is long enough,
binary trees over 4 bytes and a dictionary of 16 MB for the pages and the kernel, and the quick
way with hash chains and 256 KB for the DSP's stream. The one thing out of the usual is the
variant itself: it writes all literals plainly, and yet the encoder weighs them as if the usual
kind for literals behind a match were there. `tools/lzma_pack.py` has the encoder.

**The linker's compression** has no choices to guess: at each byte it takes zeros, unless something
before is longer, or the longest match from three bytes on, the nearest of equal ones, else a
literal (`flashimage.pack()`).

**The DSP's image** (`tools/dspimage.py`) is a stream of its own in the kernel. Its head has five
programs, each a number and a size in words, of which two are there. Each has its code and then,
behind two marks, 50 tables that the DSP gets one after another once it runs.

## What this phone has none of

The firmware's code reads some formats that nothing in this phone is in. Their parsers are compared
with that code: `tools/resource_runs.py "made up"` puts made-up ones into the emulated phone's memory
and looks at what the firmware makes of them (observed, all the same).

- **A pack of the second format** (`tools/filepack.py`) is for a file with the pictures, animations,
  sounds and texts of an application. Its tables are those of the resource image, with 91 places for
  languages. This firmware couldn't load one: the heap for it (`0x042fa1cc`+0xc) is never made, so
  the comparison gives `0x040117ae` other memory.
- **`CK`** is a Windows bitmap of 8 bits whose colour number 0 is clear, **`VM`** one of 16 bits with
  several pictures and a colour to leave out. Of that colour's blue the firmware takes the lowest five
  bits instead of the highest (`0x0405abe0`).
- **The DSP's program and its tables**, items 4 and 8, for a phone that has its own.

## The SIM lock

What the factory set is in the parameter sector (`records.LOCK_RECORD`): five locks, for the network,
a part of it, the provider, a company and the card, as 3GPP 22.022 has them, each with a list of at most
60 networks or cards that may be used, and how many wrong codes are allowed. Item 0x1f1 says which locks are on,
how many wrong codes each got and how long the next try has to wait; item 0x1f2 has the head of the
settings again and a place for the code that ended each lock. This is only about where things are:
nothing here makes a code or changes a lock.

## What is left

`open` in the list says it for each row, with the functions that touch it. By why:

- **Nothing reads it.** 17 items of the fixed NV and 37 bytes, an item each, are read by nobody but what
  copies all of it (`0x0400ddae`). Twelve numbers are written, or read, and nothing goes by them. Of the
  records that are `raw`, most of the bytes are of this kind: the 512 in the middle of a profile, what follows the codes of the
  SIM lock, most of what the home screen shows and of what the phone can do, and parts of the push
  app's files, which nothing in this firmware would write either.
- **Only the DSP's program could tell.** The first item of the fixed NV (`0x0402edec`), the calibration and the
  records of the ways of the sound (`0x081ee9fc`) go to it whole.
- **Only the factory's tool could tell.** The calibration again, which that tool sets by number, and three items that
  nothing else reads; and five that only AT commands pass on as bytes.

## Files

The firmware has few formats of its own for files. `phonefiles.py` reads and writes them. All of this is
inferred.

| File | |
|---|---|
| `wallpaper.dat` and pictures that were made smaller | the picture, and behind it 11 bytes that say which file it was made of: its size, date and time |
| `envset.ini` | the names of the files that the profiles have as tones |
| `<number>_Ring.ini` | the file that an alarm has as its tone |
| `<number>_Ring.ini`, `_Photo.ini`, `_GROUP.ini` | the file that a contact or a group has |
| `cmspushmsg.dat` | up to five notes about an MMS, which this phone can't show: who sent it, a subject and a line |
| `cmsotapath.ini` | up to five messages with settings of a connection, or with a bookmark |
| `VIRTUALARRAY_` and a number | the files and folders of a long list, while it is sorted: path, dates, size and kind |
| `RUNNING_NV_INFO.txt`, samples named `.wav` | written on a card for a test |

The switch for the log on the card in the engineering menu writes no file: `0x08047db8` and the
functions beside it, which would start and stop the log, only return 0.
