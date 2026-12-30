# The owner's records

What the phone keeps of its owner: messages, contacts, the call log, alarms, profiles
and settings. They are items of the running NV; [FLASH.md](FLASH.md#saved-state) says
how those are stored, and [nv-items.csv](nv-items.csv) which function asks for which.
This is about what is inside.

[records.csv](records.csv) has a line for every field of every kind of record:

| Column | |
|---|---|
| `records` | the kinds it is in, by their names in `nv-items.csv` |
| `offset`, `size` | in bytes; of a list, those of its first entry |
| `field` | ours. `[]` is a list, a point a part of a field. One whose name starts with `unknown` is there, and what it means isn't known |
| `what` | what it means |
| `seen` | `observed`: the emulated phone wrote it, or showed what was written there; else `inferred`, from the code. Empty when it isn't known |
| `evidence` | the functions behind it, in the ledger (`symbols/`) |

`records.py` reads and writes them all:

    kind = records.of(0x547)                    # the kind of record of an item
    contact = kind.read(data)                   # {field: value}
    contact["name"] = "Asha"
    data = kind.write(contact)                  # the same bytes again, but for the name
    kind.make(number=1, storage=1, name="Asha", phone=Phone("5550100"))
    records.split(text, reference), records.whole(packets)

What `read()` gives, `write()` turns into the same bytes, whatever they were: bytes that
no value stands for, such as the rest of a longer text behind a shorter one, are kept
beside the values until the field gets another one. In records that the phone wrote
there are none of those (observed: `make records` counts them in your dump).

Numbers have their low byte first. A record has all its bytes, used or not, and a place
that nobody used is either no item or one of zeros.

**A real phone's records are its owner's.** The layouts here come from the code and from
a phone with made-up contents. `make records` takes your dump's apart too, the deleted
ones among them, and prints how many there are and whether they come back, nothing else.
Deleting something on the phone leaves it in the flash until its sector is cleaned.

## Texts

| Where | How |
|---|---|
| most | characters of 16 bits, UTF-16 with the low byte first, and their number in 2 bytes, or in 1 for templates, in front; for profiles, broadcasts and files behind |
| radio stations, names in the lists of people | the same up to a zero |
| a contact's name | 1 or 0 for whether its characters have 16 bits, the number of **bytes**, and the name: 20 characters of 8 bits or 10 of 16 |
| numbers in the lists of people | a byte for each character, up to a zero |
| messages | one of the three alphabets of short messages, below |
| names of the protocol stack | as SIM cards have them: the alphabet of short messages with a byte for each character, or 0x80 and characters of 16 bits with the high byte first |

A phone number is packed into four bits a digit, the first in the low half, and 0xf
fills the last byte. The digits are `0123456789*#PW+?` (`0x0400e056`). In front is how
many **bytes** they take, and in a contact the kind: 0x01 is a plain number, 0x11 an
international one, which is shown with a plus.

## Messages

`messages`, 500 places from item 0x2ee on, and `stack_messages`, 200 from 0x2d on, which
the protocol stack has for the AT commands, are the same 0xe8 bytes (`0x08076c7c` makes
them): the state, the message centre, the message as it goes over the air (3GPP 23.040,
up to 175 bytes, from +0x12 on) and, for one that was written here, when.

| State | |
|---|---|
| 0 | free |
| 1, 2 | read, not read |
| 3 | a draft |
| 4 | sent, without a report wanted (observed) |
| 5 | sent, and a report is wanted that hasn't come (observed); the last part of a long message stays like this |
| 6 | sent, and the report has come, whatever it says (observed) |
| 7 | in the list Sent items too (observed); what it is for isn't known |

A received message has its time in what came over the air, where the phone writes its own clock over that
of the network unless item 0x26f is 1 (observed, `make sms`). Its reference is 0 when it
came over the air (observed); `0x08076c7c` gives one 0xff (inferred). In
RAM there are the states 8 and 9 too, for the network's report on a message; they are
stored as 1 and 2.

The byte for the coding says which alphabet the text has (`0x080754cc`):

- 7 bits a character, packed without gaps: the GSM alphabet, 128 characters at
  `0x0829a23c`, and a second table at `0x0829a33c` behind an escape: `^{}\[]~|€` take
  two codes each. The firmware's tables and those in `records.py` are the same, but that
  a page break is a space to the phone.
- 16 bits, with the high byte first.
- 8 bits, for what isn't text.

### Long texts

A text that the GSM alphabet has goes into one message up to 160 codes, any other up to
70 characters. A longer one becomes parts of 153 codes or 67 characters. Each part is a
record of its own with a header in front of its text: the element 0, with a reference
that all parts share, how many there are, and which this is. One character outside the
alphabet makes the whole text one of 16 bits. A character of two codes isn't torn apart:
the part ends one code early. `split()` does the same, which `make records` checks: it
types texts on the emulated phone, has it save them and compares all parts (observed).
How the phone splits a character of two 16-bit halves, such as an emoji, isn't known, as
none can be typed; `split()` keeps the halves together.

Item 0x2d6 has the reference of the last long text; saving one writes it (observed). The
parts are in no fixed order of places; the phone puts them together by the header
(observed), and so does `whole()`.

### What goes with them

The 10 records from 0x4e2 on aren't long messages, as it was thought before, but
**broadcasts**: what the network sends to every phone in a cell, with up to 1396
characters, a topic and a time (`0x081cdf94`). The phone lists as many as item 0x2e5
says (observed).

Item 0x2e8 has a number for each of the 500 messages; `0x08092998` writes 2 there for
one of a screened number. Item 0x2de has a byte for each, and what that marks isn't
known.

## Contacts

A contact (0x38 bytes) has its own number, which is its place, a bit for each of the 16
groups, one phone number and a name. The phone's app and the protocol stack have
different records: 0xf5 to 0x16c are the stack's, as SIM cards have them.

A favourite says which contact a key from 2 on dials. The screened numbers are texts,
sorted. There is room for 16 groups with a name each.

## The call log

One list of up to 40 entries, the newest first, 10 in each of the four items from 0x51b
on; they aren't a log each, as it was thought before. An entry says which log it belongs
to: 0 missed, 1 dialled, 2 received, 3 refused. Calls with the same number share one,
with the last ten times and how long each took, the oldest first; times are seconds
since the start of 2000. Item 0x51a has how many entries there are, and
0x516 to 0x519 how long the last call and all, the received and the dialled ones took.

## Alarms

Item 0xd31 is a table of 22 entries of 0x24 bytes: 0 to 4 are the alarms, 10 to 19 the
reminders, and 20 and 21 switch the phone on and off. An alarm that is put off comes again
after ten minutes, up to three times, as the entry five places behind it (`0x080159ca`). One
without days of the week comes once and is off then (`0x08017644`). Each entry has an
item from 0xd32 on with its text and its tone. When the table is missing, the phone
starts with ten alarms at 9:00 that are off (`0x08017c44`).

## Profiles

The five are General, Silent, My style, Discreet and Loud, in this order (observed). The
firmware gets a value by a number of its own, which `0x081ada5c` turns into a place in
the record. A name is there only for a profile that got one.

## Settings

Most are a number or a byte. `nv-items.csv` has a name for each whose meaning a window,
a dial code or the code that asks for it shows. The settings without one
are those that nothing says yet what they do. `records.of()` gives them as bytes.

The security code isn't there, but its SHA-256, and of that only what is in front of the
first zero byte, as the firmware copies it like a text (`0x0818f614`). `code_hash()`
does the same.

## What the factory set

The fixed NV's records and what the phone and its protocol stack note for themselves are in
`records.py` too, as far as the firmware's code shows what is in them; all of that is inferred.
[formats.csv](formats.csv) says for each what is still open.

- **The sound** has five tables, each with a record for every way it can go (loudspeaker,
  headset and so on), which the firmware finds by the name in front: `sound_table_1` for the codec's
  volumes (`0x081e85fa`), `sound_table_2` for the voice library of a call
  ([DECODERS.md](DECODERS.md#the-voice-of-a-call), `0x08243f9c`), `sound_table_3` for the volume of a call (`0x080617aa`),
  `sound_table_4` for the equalizer (`0x0806d39c`) and `sound_table_5` for the steps of its bands.
  Behind a name the factory left bytes that mean nothing.
- **An IMEI** has a digit for its kind and 15 more, four bits each.
- **The SIM card that was in**: `sim_seen` has the subscriber's number and `card_seen` the card's own.
  They tell a person from others as much as an IMEI does.
- **What the phone can do** (`abilities`) is what it tells the networks: class marks 1 to 3 (`0x0826fab0`,
  `0x0826fb1c`, `0x080e31a8`) and the bearer capability of a call (`0x08070e2e`) are made of its bytes, so
  3GPP 24.008 says what they mean. It was taken for settings of layer 1 before.
- **The protocol stack's own**: which bands, whether it registers and roams, what makes a weak cell more
  welcome, the neighbours of the last cell, and how many messages it keeps.
- **The networks** that the phone was on, or that count as its own, have the country's number, the
  network's and how many digits that has, two bytes each.

## What was shown

`make records` starts a phone with nothing of its owner (`tools/nv_items.py`), whose
storage got records from `records.py`, and reads the texts that the phone draws. That
way were seen: messages, received, sent and drafts, in both alphabets and in parts; a
template, a broadcast, a list of people and the counts of messages; contacts, a group, a
favourite and the screened numbers; the call log and the times of calls; an alarm and a
reminder; radio stations; the welcome note, a profile's name, the SIM's name; the SOS
message and number; both lists of the old settings for refused and allowed numbers; and
the results of games.

No screen shows the protocol stack's messages and numbers: only AT commands reach them.

GS Pay, the bank app, keeps the last five payments and its account in two records. Their fields
come from the code that takes the server's answers apart (`0x0826e1f0`) and hands them to the
windows (`0x080f4226`, `0x080f4282`). The first word is how long the rest should be. The fifth
payment lacks its last four bytes, for which the item has no room.
