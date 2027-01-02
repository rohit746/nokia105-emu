# Picture, sound and voice decoders (SC6531E / MOCOR)

What the Nokia 105 (TA-1423, SC6531E) firmware does with pictures, sounds and voices:

- [the images of its resources](#the-kinds-of-images) and [the voice of a call](#the-voice-of-a-call),
  ARM code in `kern`;
- [pictures](#pictures-from-files) and [sounds](#sounds-from-files) that come as files, in `user`.

How a sound gets from there to the codec is in [SOUND.md](SOUND.md).

The ledger has a row for each function (`symbols/image.csv`, `jpeg.csv`, `jpeglib.csv`, `lcd.csv`, `midi.csv`,
`player.csv`, `voice.csv`). All of this is read from the code (**inferred**) unless it says otherwise.

`tools/media_runs.py` (`make media`) shows the decoders at work on files that it makes itself: it boots the phone in
the emulator, puts a gradient with a disc or a tone into its memory, calls what the applications call, and compares
what comes out with what we, or Pillow, make of the same file.

| Case | Our files | What comes out (observed) |
|---|---|---|
| `pictures` | BMP of 1, 4, 8, 16, 24 and 32 bits and in runs, WBMP, GIF plain and with lines in turn, one that moves | every dot, the time of each picture, and pictures of a quarter of the dots |
| `jpeg` | JPEGs with each kind of sampling, with restarts, in passes | the library's within 16 of 255, the block's within 32 |
| `shrink` | a JPEG made smaller, at each quality | size, tables and brightness |
| `wav` | plain samples of 8 and 16 bits and IMA ADPCM, one and two sides | every sample, and a tone at the DACs |
| `recorder` | a tone for the recorder's encoder | the head of the file, and our decoder gets the tone back |
| `midi` | two notes | 440 and 880 Hz, within 1% |
| `mp3` | the heads of 252 kinds of MP3 frames | rate, bits a second, samples and length |
| `control` | noise, paused, taken up again, sent to another place and stopped through the audio service | the samples that were due, and how far it is in seconds and bytes |
| `frames` | whole MP3 frames, with the DSP's side played here | each frame in the DSP's memory; what the speaker gets is the mean of the two sides that the DSP gives back |
| `voice` | tones through parts of the library for calls | as the same arithmetic gives |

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

## Pictures from files

Wallpapers, photos and pictures in folders go through `0x080b99de`, which opens a decoder, `0x080b9a76`, which
draws the next picture, and `0x080b9bd4`. T_IMG_DEC (`0x0806e9bc`) does one request at a time and hands it to
the decoder of its kind. The first bytes say which that is (`0x081f0c58`), and a table at `0x0811c764` has the functions:

| Number | Starts with | What | Decoder | Head |
|---|---|---|---|---|
| 0 | `BM` | BMP | T_BMP_DEC, `0x08236a6c` | `0x0806eeac` |
| 1 | `00 00` | WBMP, the black and white pictures of WAP | T_BMP_DEC, `0x08236e3c` | `0x0806ef8c` |
| 2 | `FF D8` | JPEG | T_JPEG_DECODER, `0x080cc29c` | `0x081f15fa` |
| 3 | `89 PNG` | PNG | none | |
| 4 | `GIF` | GIF | T_GIF_DEC, `0x082374a6` | `0x081f1b82` |
| 5 | `00 00 01 00` or `00 00 02 00` | an icon or cursor | none | |

So a PNG or an icon is known by its kind, and can't be shown: the table has no entry for them.

What is asked for is a rectangle of the picture and the size of the target. BMP, WBMP and GIF make a picture smaller while they
read it (`0x080f26d4`): the scale becomes a fraction with a denominator of up to 15, and each dot the mean of 3 by 3 with
weights of 8 bits. `0x08280dd0` scales pixels that are decoded already, with the image block or in software.

**BMP** (`0x082361ea` chooses by the bits): 1, 4, 8, 16, 24 and 32 bits, and runs of 4 and 8. To 16 bits a colour is
rounded with a table of 4 by 4 dots, whose line goes by the line of the file, so a BMP has it upside down
(`0x082350d8`; observed, every dot). Two things are odd, and the phone must show them (observed in the emulator):

- of 16 bits with 5 for each colour, the top bit of blue also comes into the lowest of green. `0x082358d8` takes
  0x7ff0 for red and green, where 0x7fe0 would be theirs;
- in runs, the rounding starts again with each run and uses one line of its table for all (`0x08235d20`).

**WBMP**: two zeros, then width and height with 7 bits in a byte, then the lines, a 1 for white.

**GIF** (`0x080f1362`, `0x080f0da4`): 87a and 89a, LZW of up to 12 bits, lines in turn, palettes of a picture's own, the clear
colour, and what happens to a picture when its time is over. Each call gives the next picture and how many ms it stays; after the last
comes the first again (observed).

### JPEG

`0x080cc29c` looks at the heads and has one of two do the work (observed):

- the picture block ([HARDWARE.md](HARDWARE.md#jpeg-decoder-0x20200000--0x20210000)) for a plain JPEG;
- a library in software for a JPEG in passes, up to 1,920,000 dots, which the block can't decode, and for making
  a smaller file of one (`0x082801a4`).

**The library is the Independent JPEG Group's libjpeg 6b.** It checks that its callers were made for the version
62 (`0x0828e700`, `0x0828e144`), which is 6b's, and for the sizes of its structures; its errors have the numbers
of 6b's `jerror.h`, function by function; and its functions lie in the order of 6b's files. Each row
in `symbols/jpeglib.csv` names the one of the source. Built from the public source here, with its fast transform, 6b gives
the same dots as the phone for a grey JPEG in passes (observed: all 6,144).

What isn't 6b's, or differs from it:

- Only the fast transforms are in (`0x0810eb96`, `0x08296618`), and those for an output of a half, a quarter and an eighth. No
  arithmetic coding, no reduced colours, no writing in passes.
- Errors print nothing. They go back to the caller (`0x082807e4`).
- All memory comes from one piece that the caller gives (`0x0810eb2a`).
- **JPEGs in passes** need no memory for all coefficients: `0x08106c38` looks for the passes in the whole file and makes a source and a
  decoder for each, and `0x0810d8e0` reads one row of blocks from every pass in turn.

That last change has two faults (observed in the emulator, with the phone's own code):

- The loop at `0x08106db4` reads the components of a later pass without going on in the file, so all get the number of the first.
  The pass with the last bit of DC usually has all three components: its bits all go to Y, and about half the
  blocks of each are a step wrong. One sees next to nothing of it.
- With restarts in such a file the picture is damaged. The passes share the number of the restart that should come next
  (inferred); each should have its own.

An SJPG of the resources becomes a whole JPEG first ([above](#the-kinds-of-images)). Making JPEGs with the block
(`0x080cc172`) isn't modelled. Smaller copies made by the library have 4:2:0, an even width and height, and the quality
30, 50, 75, 90 or 100 (`0x08264aa8`).

## Sounds from files

The sound service ([DRIVERS.md](DRIVERS.md)) chooses a player by the kind that the name of a file says (`0x0400ea06`, `0x040362ce`).
`0x0800a422` registers the players:

| Kind | Player | Decoder |
|---|---|---|
| 0, mid and midi | MIDI64, `0x0808b6ec` | T_MIDI, the engine below |
| 5, wav | wav, `0x08204112` | T_WAV: `0x082585b0` for plain samples, `0x08258478` and `0x0825817c` for ADPCM |
| 6, mp3 | `0x08202800` | the DSP; the ARM only reads the file |
| 7, wma, and 8, amr | none | |

For a kind without a number of its own the MIDI player is tried first, then the others. The handles for 7 and 8 stay 0 (observed), so those files can't be played.

**MIDI: Sonivox EAS 3.6.10.9**, whose source Android published under the Apache licence. `0x080e5160` gives its version, 64 voices, two sides, 22,050
samples a second and the date it was built, 28 June 2011. The names of its functions in `symbols/midi.csv` are those of the public source, 3.6.10.14, whose
order, tables of functions and error numbers they share.

- There is one parser for files, MIDI of one or more tracks (`0x0828b6ac`). Those of the public source for RTTTL, iMelody, OTA, WAV and XMF aren't in the
  image, and the 9 places for effects such as reverb are empty.
- The sounds are at `0x040bc5dc`, with waves of 8 bits before them in `kern`.
- Voices go through a layer of the phone's own (`0x0828b5b4`) that has the registers of a synthesizer chip, as
  words in RAM at `0x04397eb8`. `0x08291098` does in software what that chip would, and calls its interrupt by hand. No
  peripheral of this phone has such registers.
- The parser for **tone sequences**, the kind that Java phones know from JSR 135, is there (`0x08104cec` and the 13 functions around it), but only
  `0x080e55b8` opens one, and nothing calls that or has its address. So it can't be reached; [#67](https://github.com/rohit746/nokia105-emu/issues/67).

**WAV** (`0x08257ca4`): plain samples of 8 or 16 bits (1), IMA ADPCM of 4 bits in blocks of up to 4,096 bytes (0x11), and
16 bits under 0x9999, with one or two sides. The ADPCM decoder hands its samples on 160 at a time and nothing takes what is left
over at the end, so up to 159 samples of a file aren't heard (observed).

**The recorder** writes WAV with plain samples or ADPCM of its own encoder (`0x08265fe8`), or AMR from the DSP.

**MP3**: the ARM reads tags (`0x08273f84`, `0x082749fe`), the heads of Xing and VBRI, and the head of each frame (`0x08273db0`), and the DSP
decodes the frames (`0x08257baa`). The DSP's program doesn't run in the emulator, so how an MP3 sounds can't be shown here;
[SOUND.md](SOUND.md#what-the-dsp-is-handed) says exactly what the DSP is handed and what it gives back, for MP3 and AMR.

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

Beside the library the phone has a compressor and gate of its own, which T_LVVE runs over either side when the settings ask for it
(`0x080f2c50`, `0x080f2cc0`).

With tones of ours (observed, `tools/media_runs.py voice`): the receiving side with all stages off gives back what it got; the second-order filter
(`0x04081428`) is a high-pass filter of 300 Hz to within 2 steps of 65,536 when it gets the numbers of one; the limit cuts
where it should; and the transforms of 64 and 128 points are right to a thousandth.

The arithmetic is in fractions: levels in sixteenths of a decibel (`0x04085794`,
`0x04085840`), angles with 29 bits after the point (`0x0408a660`), transforms of 64
or 128 complex numbers for 8 and 16 kHz (`0x0408a34c`, `0x0408a724`).
