# The made-up SIM card

`--sim-card` puts a card in the phone's slot, `Card` in `simcard.py`. It is a GSM card as
3GPP 51.011 (GSM 11.11) and, for its menu, 3GPP 51.014 (GSM 11.14) have it, and the
unmodified firmware takes it for one. How its bytes get to the firmware is in
[HARDWARE.md](HARDWARE.md#sim-interface-0x89000000).

![The PIN asked for, a wrong one, the PUK, an accepted one, messages, a contact saved on the card and read back, and the card's own menu](screenshots/sim.png)

*From the left: the PIN is asked for, a wrong one, two tries left, the PUK after three,
accepted, the messages on the card; a contact goes to the SIM card, is saved, and another
phone with the same card shows it; the card's menu among the applications, open, and what
comes of a choice.*

## Who it is

Everything on it is made up. The subscriber is 001010000000001, in the test network
001 01, which no operator has. Nobody gets the numbers: 555 01xx, and +1 555, an area that
there isn't. The card's number has the digits 00 where others have a country.

| | |
|---|---|
| PIN, PUK | 1234, 12345678 |
| PIN2, PUK2 (fixed dialling) | 5678, 87654321 |
| contacts | 4 in 50 places; a name has 18 bytes, a number 20 digits |
| messages | 2 in 10 places, one of them not read yet |
| menu | About, Say hello (asks for a name), Pick a colour (a list) |

```sh
./run.sh --sim-card                     # a new card each time
./run.sh --sim-card state/sim.json      # one that keeps what the phone writes, and its PINs
```

The file has the data of each file, the PINs and the tries they have left. Delete it for a
new card. A card stays the same while the phone in the live window is switched off and on.
`out/sim.log` has every command and its answer, with the time.

## What the phone asks for

[sim-commands.csv](sim-commands.csv) has every file and command that the firmware asked
this card for, what it answered and, where it hasn't what was asked for, why (**observed**,
`tools/sim_runs.py`). The runs start the phone with nothing of its owner and have it ask
for a wrong and a right PIN, take the PUK, show, save and delete contacts, read and delete
messages, change the message centre, open the card's menu, change both PINs, switch the PIN off and on
and switch fixed dialling on. `make sim` checks the list, the texts that the phone draws and
what is on the card afterwards; `--screens DIR` keeps the screens.

- **At the start**, before the PIN: a SELECT of a USIM's class, which this card doesn't know; the
  languages, emergency numbers, phase, use and number of the card, and the size of a message.
- **After the PIN**: the services, by which it decides what to look at; TERMINAL PROFILE,
  which gets it the card's menu; the subscriber; the networks; messages, fixed numbers, last calls,
  own numbers, contacts and service numbers, a record at a time. With 50 contacts that takes 9 s of the
  phone's time, while its home screen is there already.
- **From then on** a STATUS every 25 s, and what the user does.

Of what isn't there, `2f05` and `6fcd` may be missing from any card, `6f11`, `6f13` and `6f16`
are from CPHS, a convention of some operators beside the standard (inferred: from their numbers,
and `0x08067314`, which asks what a card has of it), and `7f40` is not in 3GPP 51.011.

Two things that the firmware does and a card has to get right (observed):

- **The voltage.** It starts a card at 1.8 V. If the card's directory doesn't say that it
  takes that, in bits 4 to 6 of byte 14, the firmware sets the supply to 3 V (`0x0400749e`)
  and starts it again.
- **Fixed dialling.** It is on while the contacts' file is invalid. A card then makes the files of the
  subscriber and of the last place invalid when they are first selected, to keep out
  phones that don't know of it. The firmware looks at the file's status, sends
  REHABILITATE for both and goes on. A card whose status says that they are valid while they
  are not gets no REHABILITATE, and the firmware stops after its first read is refused.

## What a network asks for

With the made-up network ([NETWORK.md](NETWORK.md)) the phone also asks for these (observed, `make cell`):

- **RUN GSM ALGORITHM.** `simcard.SUBSCRIBER` is who both sides know: a network calls
  `SUBSCRIBER.authenticate(challenge)` with 16 random bytes and gets the 4 bytes that the
  card will answer with and the 8 of the key for the air. The algorithm (HMAC-SHA-256, cut
  short) and the key are made up: every operator has its own.
- **Messages that come in**, while the phone has no room of its own for them: it writes them on the card (`6f3c`, `make sms`).
- **Writing** the key for the air (`6f20`), where the phone registered (`6f7e`) and the channels
  of the cells (`6f74`).

The card can do these, but nothing in the runs asks for them:

- **Writing** forbidden networks (`6f7b`).
- SEEK and SLEEP, which the firmware has not used at all.

Not on the card: call charges (so there is no INCREASE), cell broadcast settings,
packet data, and in the toolkit more than text, input and lists.
