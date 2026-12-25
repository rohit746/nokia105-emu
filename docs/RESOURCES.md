# The MOCOR resource image (`sres0001`)

`rsrc`, 2,355,816 bytes in the Nokia 105 (TA-1423, SC6531E) firmware that start
with `sres0001`, has what the phone shows and
plays: pictures, animations, tones, texts in 13 languages, fonts, the
dictionaries of the text input, colours and rectangles. It lies in the flash as
576 LZMA pages ([FLASH.md](FLASH.md)) and is mapped at `0x08500000`. The code that
reads it is in `symbols/resource.csv`, what draws from it in `image.csv` and
`font.csv`.

`tools/resources.py` parses the image into objects and builds it again from them
alone: every offset, size, table and filling is worked out anew. The result is the
same, byte for byte, and each byte has a name (`make resources`, part of `make
test`). `tools/resource_runs.py` has the firmware's own code find and draw the
entries in the emulator and compares. Neither prints or keeps anything of the
contents; `tools/resources.py extract` writes them to `out/resources`, which git
ignores and which must stay on your machine.

"Observed" means that a run shows it; the rest is read from the code or follows
from the image (**inferred**). Numbers have their low byte first, but in the
pictures and fonts, which have the high one first unless it says otherwise.
Offsets are in bytes.

## In short

| | Entries | Decoded |
|---|---:|---|
| Pictures | 413 | all; the GIF in 2 and the JPEG scan in 6 stay as they are coded |
| Animations | 6, of 27 pictures | all |
| Tones | 32 | files of known formats: 28 MIDI, a WAV, an AMR, an MP3 and one with a few words in place of a tone |
| Texts | 3,254 in each of 13 languages | all |
| Fonts | 12, with 14,290 glyphs in 26 sizes | the glyphs and which character has which; the tables that join letters are OpenType's |
| Others | 469: 17 parts of 4 dictionaries, 452 empty | all but 11 bytes of a dictionary's head |
| Colours, rectangles | 55, 3 | all |

Bytes by what they are:

| | Bytes |
|---|---:|
| fonts | 896,822 |
| texts | 828,045 |
| others | 235,290 |
| tables | 185,404 |
| pictures | 109,589 |
| filling | 46,751 |
| sounds | 34,945 |
| animations | 7,632 |
| heads | 4,792 |
| names of entries and languages | 3,616 |
| the picture shown at the start | 2,454 |
| colours and rectangles | 476 |

## The number of an entry

The firmware asks for an entry by a 32-bit number and a type:

| Bits | |
|---|---|
| 0 to 15 | which one in its module, **from 1 on**; 0 is none |
| 16 to 29 | the module, below 64 |
| 30 | set: the phone's own pack; else that of the application whose window asks. There is only one pack here, so both find the same |

Each type counts for itself: picture 5, text 5 and colour 5 of a module are three
things. The types, by the place of their table in a module's head:

| Type | | Asked for by |
|---|---|---|
| 0 | picture | `0x04012fa0` |
| 1 | animation | `0x04012e7a` |
| 2 | sound | `0x040131c4` |
| 3 | text | `0x04013224` |
| 4 | font, by its place alone | `0x040134ae` |
| 5 | other: a part of a dictionary | `0x040131ba` |
| 6 | colour | `0x0401321a` |
| 7 | rectangle | `0x04013748` |

[resources.csv](resources.csv) has the 41 modules: where each lies in the image, its
size, and how many entries of each type it has, so `0x40000000 + (module << 16) +
n` with n from 1 to that count is every number there is. Module 0 has what all share,
and all colours, rectangles, tones and dictionaries; module 1 has the fonts and nothing
else. 19 modules are empty.

A text's number is the same in every language. The language comes from the first
byte of `0x042fa1cc`, a number below 91; those with bit 2 set in NV item 0x195 have
texts, and the texts of a module are kept in the order of these (`0x04013570`):

| Place | Number | Language | | Place | Number | Language |
|---:|---:|---|---|---:|---:|---|
| 0 | 1 | English | | 7 | 30 | Gujarati |
| 1 | 6 | Hindi | | 8 | 31 | Kannada |
| 2 | 16 | Urdu | | 9 | 32 | Malayalam |
| 3 | 23 | Bengali | | 10 | 33 | Oriya |
| 4 | 27 | Telugu | | 11 | 34 | Punjabi |
| 5 | 28 | Marathi | | 12 | 69 | Assamese |
| 6 | 29 | Tamil | | | | |

The numbers and places are observed; the languages are the names that the image has
in the same order, and the scripts drawn in the runs `language 2` (Urdu) and
`language 7` (Gujarati) fit. `0x040134f4` looks up OpenType's tag for a language in
a table that is one place off: for 27, Telugu, it gives Marathi's.

## The image

| Offset | Size | |
|---|---:|---|
| 0 | 8 | `sres0001` |
| 0x8 | 4 | 0x10, where the next list starts |
| 0xc | 4 | 0x00010003, a version |
| 0x10 | 8 | where the pack starts, 0x140, and its size. `0x040132fa` reads the first; room for 32 more pairs follows, all 0 |
| 0x118 | 4 | 0; `0x04012494` raises an assertion when its first byte is 0x20 or more |
| 0x11c | 3 × 12 | a tag of four letters, an offset and a size: `logo`, `lang`, `cscs` |
| 0x140 | | the pack, then the three parts |

- **`logo`** is the picture that the phone starts with, a bitmap (`0x04015f14`,
  observed). At the next whole word follow 12 bytes, a line as in a table of pictures.
- **`lang`** has a 0 and for each language a number, from 0 on, and a name in 20 bytes.
- **`cscs`** has a 0 and then names that whoever built the image gave to 89 entries: a
  byte with the type, one with the module, two of 0, four with the place **from 0
  on**, four of 0, and the name with a zero, up to a whole word. All 55 colours have one and 34
  pictures. `extract` writes them to `names.csv`.

No code was found that reads `lang` or `cscs`.

## The pack

There are two formats of packs, and **this is the first**, in memory. The second is
for packs in files (`0x04011812`), whose modules have heads of 116 bytes; a pack that
an application has in a file is always taken for one of these (`0x04013828`), so the
code that reads the first format from a file has no way to run. In a run
`0x04013354` opens one pack, this one, as number 1 (observed).

| Offset | Size | |
|---|---:|---|
| 0 | 8 | `tres0001` |
| 0x8 | 4 | 0x10 |
| 0xc | 4 | flags, 0 here. Bit 16 says that all texts have 16-bit characters behind their length, without a mark (`0x0401228a`) |
| 0x10 | 4 | the pack's size |
| 0x14 | 64 × 4 | where each module starts in the pack, 0 for none |
| 0x114 | 128 | a version as text |
| 0x194 | 132 | whom it was made for, as text |
| 0x218 | | the modules, right behind each other |

A **module** starts with a table for each type, 0 to 7, of 12 bytes: where it is in the
module, how many entries, and the bytes that all of the type take. What follows
is in the same order, so the first and the last number give the next first one. All
offsets below count from the module's start.

**Pictures and animations**: two offsets, of a list of sizes and of a list of
places. A size has 12 bytes: width, height, a word that says what kind it is, and the
bytes the picture takes; a place is an offset. `0x04012eec` reads the place and the
bytes, and nothing was seen to read the rest. For an `SGIF` width and height are
swapped. The word:

| | |
|---|---|
| 0x1 | `BM` |
| 0x108 | `SGIF` |
| 0x20a | `SJPG` |
| 0x30c, 0x316 | `ABM`, 20 and 361 of them; what the difference is remains open |
| 0x31a | `sabm` |
| 0x420 | a picture that code draws |
| 0x0303, and from bit 16 on how many pictures | `SMOVARGB` |

**Sounds and others**: for each its kind, its size and its place, 4 bytes each. The
kinds of sounds are those of `0x0400ea06`: 0 MIDI, 5 WAV, 6 MP3, 8 AMR, 11 nothing
known. Of the others it is 0.

**Texts**: for each language two numbers, where its list is and how many words of
four bytes its texts take. Then come the lists, one place for each text, and behind all
of them the texts, language by language. A text that a language has twice is there
once. By its first byte (`0x04013224`):

| First byte | |
|---|---|
| 0x80 | one byte of 0, two with the size in bytes, then 16-bit characters. No zero ends it |
| 0x81, 0x82 | an assertion; none is here |
| any other | characters of 8 bits, the first 256 of Unicode, up to a zero |

The image has the short form for a text whenever its characters allow it. So the
Indian languages have some texts in Latin letters in it.

**Fonts**: for each a number and an offset, there for each language a size and a
place. All languages have the same twelve.

**Colours** have 8 bytes: the colour in 16 bits and whether it is there, 1.
**Rectangles** have 12: four numbers of 16 bits and the same.

**Filling**. Every entry starts at a whole word, and what fills up the one before
tells where it comes from: 0xad behind pictures, 0xcd behind sounds and others, 0xdd
behind fonts, 0 behind texts and in the names.

## The pictures

[DECODERS.md](DECODERS.md) has the formats. How their packer splits a line into runs,
so that it can be done again: dots that are equal count as a run from three on, or
when they reach the end of the line; what differs before goes with it. This holds for
the runs of `ABM`, of the bitmaps and of the glyphs. Of an `ABM` in runs, the dots
get two more bytes of 0 when they end with a 16-bit word. `tools/pictures.py` makes
all of these again from the dots, and keeps the GIF and the scan of a JPEG.

## The fonts

They are in this image, in module 1, and nowhere else. The firmware reads them when it
starts (`0x04013354`): it opens each with `0x08273010` and draws from the image, without
a copy (observed).

| | Script | Characters | Glyphs by size |
|---:|---|---:|---|
| 0 | Latin | 482 | 12: 479, 16: 483, 23: 22 |
| 1 | Arabic | 1,001 | 12: 1,372, 16: 1,372 |
| 2 | Devanagari | 133 | 12: 789, 16: 789 |
| 3 | Bengali | 152 | 12: 598, 16: 598 |
| 4 | Tamil | 74 | 10: 164, 12: 164, 16: 164 |
| 5 | Telugu | 95 | 12: 612, 16: 612 |
| 6 | Gujarati | 86 | 12: 997, 16: 997 |
| 7 | Kannada | 88 | 12: 397, 16: 397 |
| 8 | Malayalam | 100 | 12: 265, 16: 265 |
| 9 | Oriya | 92 | 12: 572, 16: 572 |
| 10 | Gurmukhi | 130 | 12: 280, 16: 280 |
| 11 | Ethiopic | 462 | 12: 525, 16: 525 |

A font (all numbers have their high byte first):

| Offset | Size | |
|---|---:|---|
| 0 | 4 | `sfon` |
| 0x4 | 4 | 1, checked |
| 0x8 | 4 | the script's tag, as OpenType has it |
| 0xc | 2 | 3, checked |
| 0xe | 2 | how many sizes |
| 0x10 | 2 | 1 |
| 0x12 | 2 | flags: 0x800 for all but Latin |
| 0x14 | 5 × 4 | the tables `cmap`, `GDEF`, `GSUB` and `GPOS`, 0 for none, and a 0 |
| 0x28 | 4 each | the sizes |

The four tables are OpenType's own: `cmap` has one part of format 4, for Unicode, and a
number of 16 bits behind it, which nothing was seen to read. The others say how
letters join and move.

A **size** starts at a whole word, with 32 bytes: the size (1 byte at 0), the same or
nearly the same twice (at 2 and 3), at 0x10 what most glyphs have, five bytes in the
order of the table below, at 0x15 how far the letters rise and at 0x16 the height of a
line, at 0x17 how the dots are kept, at 0x18 the number of glyphs, at 0x1c 0x20. Then the
number of ranges, 16 bits, the last glyph of each, the first of each, and the place of
the first in the list that follows: 4 bytes for each glyph, from offset 0x20 of the size on
(`0x0827381c`).

A **glyph** (`0x08272cf0`) starts with a byte that says what of the usual values it
replaces, each in one byte in this order:

| Bit | |
|---|---|
| 0x08 | how far the pen moves on |
| 0x10 | where the dots start, right of the pen, signed |
| 0x40 | their width |
| 0x20 | how far the first row is above the line, signed |
| 0x80 | their height |
| 0x04 | two bytes with the size of the runs follow |

Dots kept in the way 0 have one bit, each row from a new byte on, the highest bit first.
In the way 2, that of both Bengali sizes and the size 16 of the Arabic, Devanagari,
Gujarati and Ethiopic font, a dot has one of 12 levels, and
the rows are packed together in numbers of 4 bits, the high ones first (`0x0810264c`):

| Number | Then | |
|---|---|---|
| 0xf | levels | each a dot, up to the next number above 11 |
| 0xe | a count, a level | so many dots of the level |
| 0xd | a count | so many clear dots |
| 0xc | a count | so many full ones, of level 11 |
| 0 | | the end |

A run of more than 15 is split; what is left of it, when fewer than three, goes with
the dots that follow, or stands alone at the end. The levels stand for the strengths 0,
16, 32, 48, 64, 96, 128, 160, 192, 224, 240 and 255 (`0x08154bf0`).

## The dictionaries

The 17 entries of type 5 that have more than one byte are the four dictionaries by which
the text input guesses a word from one press for each letter. A dictionary is cut into parts of
15,360 bytes, each an entry; the last is shorter. For every other language that the code
knows an entry holds one byte, 0. `tools/dictionaries.py` takes them apart and builds them again.

| Entries | Language | The phone's number for it, the maker's | Bytes | States | Words for 1, 2, 3, 4 keys |
|---|---|---|---:|---:|---|
| 1 to 3 | English | 0x20, 0x109 | 36,651 | 2,326 | 40, 445, 2,689, 8,087 |
| 4 to 6 | English, never used | none, 0x109 | 36,651 | 2,326 | the same |
| 122, 123 | Hindi | 0x9, 0x139 | 29,272 | 1,533 | 82, 945, 3,586, 6,570 |
| 437 to 445 | Bengali | 0x5, 0x14b | 132,264 | 6,690 | 78, 1,118, 6,538, 18,572 |

`0x082773ec` asks for the parts when the language of the input changes. In the menu
"Dictionary" of a message English brings entries 1 to 3, Hindi 122 and 123 and Bengali 437
to 445, and no number of a language brings 4 to 6 (all observed). These are the first
dictionary again: only four bytes of the head differ, the mark among them, which the firmware
compares with 0xc36e. With 0x2b67 `0x08161258` refuses it (observed: 0x28). The code would also give
entries 1 to 3 to a language 0x50 and 437 to 445 to 0x54, which this phone doesn't have.

**A dictionary is no list of words** but a machine of states. In a state each key has a list
of pairs, the likeliest first: a letter of the key, and the number of the word so far behind which
it goes. So a list of n pairs turns the words so far into n new ones, already in the
order in which the phone offers them. The key then leads to the next state. States
share what follows them and lead back to earlier ones. So there are words for keys of any
length, among them many that nobody would write, and **a dictionary has no number of words**,
only one for each number of keys. Nothing in the data says which are real words. A list ends for
the phone with the first pair whose word there isn't, and has 32 words at most.

A pair doesn't have the letter itself. The keys have their letters in an order of their own, and
for the first four letters of a key behind one of the first four of another there is a table that says
which is the likeliest (`0x08160754`). So most of the pairs are the same few.

The head begins with a copyright line of the input method's maker, 32 bytes. Then:

| Offset | Size | |
|---|---:|---|
| 0x20 | 2 | 3, and 0 for this kind of dictionary |
| 0x22 | 1 | flags, 0 here. Bit 1 would say that there are no capitals, bit 4 that pairs have one more bit |
| 0x23 | 2 | 4 and 5; the firmware refuses more than 4 and 8 |
| 0x25 | 2 | how many keys, for the letters by likelihood and for those to show: 10. The first is the key 1, the last 0 |
| 0x27 | 2 | how many machines, 1, and how many ranges of characters: 2 for Bengali, else 0 |
| 0x2c | 4 | what the input must be able to do, a bit each |
| 0x30 | 2 | the format, 3 |
| 0x32 | 4 | not known; nothing reads it |
| 0x36 | 2 | the language, by the maker's number |
| 0x38 | 3 | 2; the alphabet, 0xf; and a 1 that is kept, for what wasn't seen |
| 0x3b, 0x54 | 1, 1 | the mark, the high byte first |
| 0x3d | 2 | the sign that ends a sentence, 0 for Hindi |
| 0x3f | 2 | the keys that have signs instead of letters, a bit each: 1 and 0 in English |
| 0x41 | 4 | not known; nothing reads it. It differs between the two English ones |
| 0x45 | 4 | where the letters are, by likelihood and to show |
| 0x49 | 4 | where the places of the near blocks and the groups are |
| 0x4d | 4 | where the sets of keys and the order of the letters are |
| 0x51 | 3 | the size of the signs, and where they are |
| 0x55 | 2 | where the pairs are |
| 0x57 | 4 | where the states are, in units of four bits |
| 0x5b | 4 | the sizes of the pairs and of the sets of keys |
| 0x5f | 12 | the steps and the missing number (see below) of the sets of keys, then of the pairs |
| 0x6b | 11 | how many groups, how many near blocks, then the steps of a group's number and of one in it |
| 0x76 | 4 | only with ranges of characters: where a table that is empty here and the ranges are |

What isn't in the table is 0, and nothing reads it. Which bytes the input reads was seen in a run
with each of the three (observed).

The tables, in the order in which they come:

- **Letters by likelihood**: for each key how many, one byte; then all small letters, 16 bits each, and all
  capitals.
- **Letters to show**: the same, with a count for capitals too. `0x08161b04` reads them; no call of it
  was found.
- **Near blocks**: the places of the first blocks of states, 4 bytes each.
- **Groups** of the other blocks: 2 bytes for the step from one to the next and 4 for the place of the first.
- **Sets of keys**: 12 bits for each, a bit for a key.
- **Order of the letters**: a byte for each key before, letter before and key, which has the numbers of four
  letters in two bits each, the likeliest in the lowest.
- **Pairs**: two bytes, the letter and the number of the word.
- **Signs** of the keys without letters: a count for each, then the characters.
- **Ranges of characters**: the first one, 2 bytes, how many more and 0. Then a byte for each character: its key
  in the high half; in the low one 0xc for a letter, 0xd for a sign and 0xe for a digit; 0xff for none.

The **states** are made of units of four bits, the high half of a byte first. A **number** takes one
to four of them (`0x08161448`). It has three steps: while what was read is not below the
next step, that step is taken off, 16 times the rest and the next unit make the new number, and in the end all
steps that were taken off are added again. A state has:

1. the number of its set of keys. The missing number stands for a set that isn't in the table, and
   its 12 bits follow;
2. for each key its list and then its place. In the first unit of a **pair** the high bit says that it is the last of the list;
   the other three begin its number. The first 64 pairs of the table leave it once the list has
   had them, so those behind move up (`0x08161358`). The missing number stands for a pair that isn't in the table: 8
   bits for the word and 4 for the letter follow;
3. a **place** (`0x08161788`) is a unit of 0 when the next state comes right behind this one. 1 up to the number of
   near blocks is one of these. Anything above begins the number of a group; a second number then says
   which place in the group it is, so the place is the group's first one plus that many steps.

A **block** is a state and those that come right behind it. The first state of all begins a word, and
nothing leads back to it. In a group each block begins at a whole number of steps, with 0 in between; a long
one takes up several places. The next group follows right behind the last block, or, in a few places, behind the whole
place of a short one.

## Compared with the firmware

`tools/resource_runs.py`, in the emulator. The first run borrows a thread and
calls the firmware's functions; the others are runs of the phone, in which what it
asks for and draws is compared.

| Run | | Compared | Different |
|---|---|---:|---:|
| `calls` | places and sizes that `0x04012eec`, `0x04012dc6`, `0x04013012` and `0x0401232c` give: 413 pictures, 6 animations, 32 sounds, 469 others, 3,254 texts in 13 languages | 43,222 | 0 |
| | every `ABM`, `sabm` and bitmap drawn, with the strength of each dot for the first two | 405 | 0 |
| | the 27 pictures of the animations, with their time | 27 | 0 |
| | the 8 that stay coded, drawn by the firmware and decoded by Pillow, up to 32 of 255 apart (the firmware dithers) | 8 | 0 |
| | the heads it puts before the scan of a JPEG, for the 6 pictures and for each quality | 11 | 0 |
| `made up` | what this image has none of: a pack of the second format, `CK` and `VM` ([FORMATS.md](FORMATS.md#what-this-phone-has-none-of)) | 34 | 0 |
| `tour` | texts it asks for; glyphs of the Latin font | 217; 716 | 0 |
| `language 2` | the same, glyphs of five fonts | 558; 2,959 | 0 |
| `language 7` | the same, of seven | 570; 3,418 | 0 |

Of a glyph the record that `0x08272cf0` makes is compared, and when it is drawn onto 16
bits, the dots on the target of a plain one and the unpacked strengths of one in
levels.

The emulator's own JPEG block uses Pillow for the last step too, so the pictures of
kind `SJPG` show that the heads and the scan are understood, not how the chip
rounds.

`tools/dictionary_runs.py` does the same for the dictionaries, with keys pressed in a
message and by calling the firmware's lookup, `0x0816e528`, for every row of up to three keys and for a row
that takes each step of each state:

| Dictionary | Words shown for typed keys | Rows of keys looked up | Words found | Different |
|---|---:|---:|---:|---:|
| English | 175 | 14,443 | 24,893 | 0 |
| Hindi | 208 | 6,984 | 16,611 | 0 |
| Bengali | 214 | 35,125 | 74,878 | 0 |

## Open

- 11 bytes in the head of a dictionary: two that only mustn't be too large, one that is kept, and
  eight that nothing reads.
- What the second English dictionary is for, if not another maker's phone.
- The two kinds of `ABM`, 0x30c and 0x316, and the bytes 5 and 7 of a `sabm`: 1 but for
  one picture, and 0.
- The number behind the `cmap` of a font.
- Who reads the parts `lang` and `cscs`, if not the tool that made the image.
