# Pictures and voice decoders (SC6531E / MOCOR)

Two parts of the Nokia 105 (TA-1423, SC6531E) firmware that work on data alone:
what draws the images of its
resources, and the library that the task T_LVVE runs over the voice of a call.
Both lie in `kern`, both are ARM code, and the ledger has a row for each
function (`symbols/image.csv`, `jpeg.csv`, `lcd.csv`, `voice.csv`). All of this
is read from the code (**inferred**) unless it says otherwise.

## The kinds of images

`0x0405af7c` tells what an image is by its first bytes and gives a number, by
which `0x0405b090` hands it on. `0x0405b3a0`, `0x0405b5f0` and `0x0405b584` open,
draw and close what has several pictures.

| Number | Starts with | What | Decoder |
|---|---|---|---|
| 0 | `BM`, `CK`, `VM` | a bitmap; `VM` holds several | `0x040311fc`, `0x04030f50` |
| 1, 2 | `FF D8`, `SJPG` | a JPEG | `0x0406cf90`, the picture block |
| 4 | `SGIF` | a header of 12 bytes and a GIF behind it | `0x0406cb08` |
| 5 | `ABM` | runs or plain dots with a palette | `0x0406a594` |
| 6 | `GIF8` | a GIF | `0x0406cb08` |
| 7 | `SMOVARGB` | an animation of `ABM` pictures | `0x0406a974` |

The runs draw 0, 1 or 2, 4, 5 and 7 (observed: `tools/drivers.py tour` and `day`
with `--module image`). Two more are told apart before that: `sabm`, a picture that fills
a larger place (`0x0401b970`, drawn in `user` by `0x081ebe5c`), and `user`, the name of
one that code draws (`0x0401b9a2`). [RESOURCES.md](RESOURCES.md) says where the
pictures are and how many there are of each kind; `tools/pictures.py` decodes them
and makes them again.

The numbers in the headers of the formats of this firmware have their high byte
first:

- **`SGIF`**: at 4 the number of pictures, at 6 the height, at 8 the width.
- **`SJPG`**: at 4 the height, at 6 the width, at 8 the components, which must be
  3, at 10 the quality, 0 to 4. What follows is the coded picture, one pair of
  Cb and Cr for two dots of a line. `0x0407cc78` makes a whole JPEG of it with
  tables of its own: the standard's Huffman tables, and its example of quantisation
  scaled as usual for the qualities 40, 50, 70, 85 and 95. One number for quality 3 differs,
  18 in place of 21 in the third row.
- A **bitmap** of the resources is a Windows one of 16 bits, its lowest line first,
  with the compression 0x1003: each line in runs, two bytes, how many dots differ and how
  many after them are equal, and behind them the dots, low byte first; a pair of
  zeros ends the line (`0x0402fb5c`).
- **`CK`** is a bitmap of 8 bits with a palette, in which colour number 0 is clear. **`VM`** has the head of
  a 16-bit one, at 6 the colour that is left out, and at 10 where a list starts: how many pictures, and for
  each a word, whose top bit says that it is plain and leaves nothing out, and its place. Neither is in the
  resources; `tools/resource_runs.py "made up"` has the firmware draw some (observed).
- **`sabm`**: at 4 how it fills a place: 1 by repeating, 2 by repeating its lines and
  stretching the column in the middle, 4 the other way round, 8 by stretching the
  middle of both; at 6 whether an `ABM` follows or plain dots of 32 bits, blue first and the
  strength last; at 8 the width, at 10 the height. It is 12 bytes long. A place of one
  dot stays as it is.
- **`user`**: at 12 the name, with a zero.
- **`SMOVARGB`**: at 8 how long a picture stays, at 10 how many there are, at 16
  where each starts, with four bytes, at a multiple of 4.
- **`ABM`**: at 3 the kind, a letter; at 4 the width, at 6 the height, at 8 how
  many colours are opaque, with the clear colour 0 among them, at 10 how many let
  something through; at 12 four bytes with the margins that are clear: top, left,
  bottom and right. At 16 the palette starts, without colour 0, then come the
  strengths of the colours that let through, up to an even address with 0xff, then the dots.

| Kind | Palette | Strengths | Dots |
|---|---|---|---|
| `P` | 16 bits | bytes | plain |
| `Q` | 24 bits, blue first | bytes | plain |
| `R` | 16 bits | bytes | in runs |
| `S` | 16 bits | half bytes | plain |
| `T` | 16 bits | half bytes | in runs |
| `U` | 24 bits, blue first | bytes | in runs |

A dot has as many bits as the number of colours needs. Plain dots are packed into
16-bit words from the lowest bit up, one line right behind the other, and each
word has its high byte first. In a picture in runs the first word says how many
bytes the runs take: pairs of bytes, how many dots differ and how many after them
are equal, with a pair of zeros at the end of a line. Behind them lie the dots,
one for each run of equal ones, in words with the low byte first. When they end
with a word, another of 0 follows.

A function of `0x0409a2e0` draws the plain kinds and one of `0x0409a340` or
`0x0409a364` a line of the others, by the target: 16 bits, 32 bits with the image's
strengths, or 32 bits mixed with what is there.

### Calling them

`0x0405b090` and `0x0406a594` take two structures. The rectangles in them are four
16-bit numbers in the order top, left, right, bottom, and the last line and column
belong to them.

| | Request | Target |
|---|---|---|
| +0 | address of the image | address of the description below |
| +4 | its size | rectangle |
| +8 | rectangle in the image | |
| +0x10 | 1 to draw it in one colour | |
| +0x14 | that colour, 16 bits | |

The description has at +0 whether a target of 32 bits is mixed (1) or overwritten
(0), which must be 0 for 16 bits; at +4 the format, 0 for 16 bits and 2 for 32;
at +8 the length of a line, at +0xa the height and at +0xc the address.

These functions need no hardware and no task but for `mem_alloc` (`0x0400bb6e`)
and `mem_free` (`0x0400bd3e`), so they can run alone on images of our own. JPEGs
need the picture block. `0x0406a594` did so with an image of each kind made by
hand, into all three kinds of target, and drew what this page says (observed).

## The voice of a call

The library calls itself LVVE_3.12.01 (`0x0408fff0`). T_LVVE (`0x08243a98`) waits
for five signals: open, new settings, a block of the microphone, a block of the
received voice, and close. It runs in each call over the made-up network ([DSP.md](DSP.md#a-call)), over 20 ms of each side at a time.

In the calls of `make calls`, with the settings of a phone that is new and without a headset, the stages 1 to 4 and 6 to 8 of sending
ran, and 2, 3, 6 and 8 to 10 of receiving (observed). Three parts did not: the filter with coefficients of the settings (`0x040843e0`),
the noise suppression that the stage 3 of receiving has (`0x04093720`), and the noise for a muted voice (`0x0408a1f0`). What the microphone hears, a tone of
440 Hz, goes out 1.6 times as strong, after two seconds in which the stages settle. What comes in, one of 1000 Hz at the step 5 of the volume, is played 1.2 times as
strong in a call that the phone makes and 0.7 times in one that it takes. Why these two differ wasn't looked into.

Samples have 16 bits at 8 or 16 kHz, and a block 10 ms. Each side works through
its stages in this order, those that the settings turn on:

| Stage | Sending, `0x04091814` | Receiving, `0x04090984` |
|---|---|---|
| 1 | the reference, what the loudspeaker plays, later by the settings: `0x040931bc` | |
| 2 | high-pass filter: `0x04081428` | the same |
| 3 | echo canceller and noise suppression: `0x0408c7c4` | noise suppression: `0x0408c438` |
| 4 | the level of the noise, for the other side: `0x0408f504` | |
| 5 | filter with coefficients of the settings: `0x040843e0` | the same |
| 6 | gain control: `0x040922a4` | the same |
| 7 | compressor: `0x0408df30` | |
| 8 | gain: `0x0408aff0` | the same |
| 9 | | fit to the noise around the phone: `0x0408f860` |
| 10 | | high-pass filter and limit: `0x0408ad60` |
| 11 | silence for mute | silence for mute, or a little noise: `0x0408a1f0` |

**A stage** has a handle and the same few functions: one gives the memory it
needs, in four regions, one opens it there, one checks and keeps settings, one
asks for a reset, and one runs it. Settings and a reset take effect with the next
block. They return 0, 2 for something missing, 3 for a value that can't be, and 4
for a length that isn't whole blocks.

**The echo canceller** (`0x04095f70`) splits 16 kHz into two bands and runs an
adaptive filter over each (`0x0408528c`). A second filter runs beside it and
controls how fast the first learns (`0x040942a4`). What is left goes through a
suppression in the spectrum (`0x04094a60`): it takes the echo's rest and the noise
out of each frequency and puts noise in their place, so that the line doesn't go
dead.

**The noise suppression** of the received voice (`0x04093720`) does the same with
the noise alone. Both keep the noise in 26 bands, 34 at 16 kHz, and renew its lower
end every 150 blocks.

**The compressor** has up to six bands with a curve of up to five points each, and
measures its levels over pieces of half a millisecond.

The arithmetic is in fractions: levels in sixteenths of a decibel (`0x04085794`,
`0x04085840`), angles with 29 bits after the point (`0x0408a660`), transforms of 64
or 128 complex numbers for 8 and 16 kHz (`0x0408a34c`, `0x0408a724`).
