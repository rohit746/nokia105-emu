# The made-up network

`--cell` puts a GSM network around the phone: two cells next to each other, which exist only in the
emulator. Nothing is transmitted and no operator is involved. With the made-up SIM card the unmodified
firmware finds a cell, registers, and shows the signal's bars and the network's name. It gets and sends short messages,
and codes such as `*100#` get an answer.

```sh
./run.sh --sim-card --cell              # the PIN is 1234
./run.sh --sim-card --cell -100         # the nearer cell at -100 dBm: two bars
./run.sh --sim-card --cell --sms "20000:+15550100101:Hello"    # a message for the phone, after 20 s
```

![The home screen with five bars and the network's name, with one bar, and with a card that the network refused](screenshots/network.png)

*From the left: registered, with five bars and the name; the same with a weak cell; a card with a key that the network
doesn't know, which leaves only emergency calls.*

Without `--cell` there is no cell, as before, and the phone has no coverage.

| | |
|---|---|
| network | 001 01, for tests, which no operator has; "Made-up Net" |
| subscriber | the one of the card, 001010000000001 ([SIM.md](SIM.md)); both know the key |
| location area | 0101 |
| cells | channel 20 with the colours 1 and 1, as loud as `--cell` says (-60 dBm), and channel 33 with the colours 1 and 2, 15 dB weaker |

`out/network.log` has the messages on layer 3 and each access burst, with the time, but not the system information and the
empty paging blocks. `out/messages.log` has the short messages both ways.

## Short messages

**To the phone.** Press `m` in the live window: a second window lists the messages and has a line to write one. Or give
`--sms MS:FROM:TEXT`, as often as you like: a message at that time of the phone's, in ms. FROM is a number or a name of up to 11
letters. Any text will do; a long one goes in parts, and one with letters outside of the alphabet of short messages, such as
नमस्ते, in 16 bits a letter.

**From the phone.** Write one on it, or answer one, and send it to any number. The window and `out/messages.log` have its text, in
one piece. Nobody else gets it. Who has a number is made up:

| Number | |
|---|---|
| 5550199 | nobody: the message never arrives, and a report says so |
| +15550100100 | the phone's own: the message comes back |
| any other | somebody who gets the message at once |

**Reports.** Messages, Message settings, Delivery reports. Then the phone shows "Delivered to:" or "Not sent to:" with the number.

![A message read, one on its way, its report, a menu that the network answers a code with, and the answer to a choice](screenshots/network-messages.png)

*From the left: a message that came, one on its way, the report on it; the answer to `\*101#`, which asks back, and to the choice 1.*

## Codes

Type one on the home screen and press the green key (USSD):

| Code | Answer |
|---|---|
| `*100#` | a balance, made up |
| `*101#` | a menu: the network asks back, until it gets 1 or 2 |
| `*102#` | a text in Hindi |
| others | an error: the phone shows "Request not completed" |

`ussd.ANSWERS` has them: a text for each, or a function that yields its questions and returns the last text.

## In layers

| File | |
|---|---|
| `dsp.py` | frames of the phone: hands bursts and blocks between the ARM and what is in `Dsp.cells` ([DSP.md](DSP.md#a-cell)) |
| `cell.py` | layer 1 of the network: which block is in which frame, who has which channel, paging blocks (3GPP TS 45.002) |
| `lapdm.py` | layer 2: blocks that arrive whole, once and in order (3GPP TS 44.006) |
| `network.py` | layer 3: who is registered, and the procedures (3GPP TS 24.008, 44.018) |
| `gsm.py` | the messages of layer 3 as bytes |
| `sms.py` | the service centre for short messages, and the two layers that carry them (3GPP TS 23.040, 24.011) |
| `ussd.py` | supplementary services and codes (3GPP TS 24.080, 24.090) |

`network.py` knows nothing of frames or of the DSP, and `cell.py` nothing of the ARM. What comes on top plugs in here:

- `network.services[protocol] = handler` takes the messages of calls, short messages or supplementary services; until
  somebody does, the network refuses these services with "service option not supported". Nobody takes calls yet (#60);
- `network.page(imsi, then, lost)` calls a phone, and `then` gets the connection, the one that is there if there is one; `lost` is called
  when nobody answers;
- `connection.send(message, sapi)`, with SAPI 3 for short messages;
- `connection.hold()` when something begins and `connection.done()` when it ends: the last one to end releases the connection.
  `connection.release()` ends it at once.

A cell does nothing by itself. It goes on when the phone listens or sends, so it costs no time while the phone sleeps, and a
run is the same each time. Challenges and TMSIs look random but are the same in each run too.

## What goes by

Observed; all from the second on is in the log, and `tools/cell_runs.py show registers` prints it:

| | From | |
|---|---|---|
| 1 | cell | bursts to find it by, and its system information of the types 1 to 4 |
| 2 | phone | an access burst: CHANNEL REQUEST |
| 3 | network | IMMEDIATE ASSIGNMENT of an SDCCH |
| 4 | phone | LOCATION UPDATING REQUEST with its IMSI, in the block that opens the link |
| 5 | network | AUTHENTICATION REQUEST with 16 bytes |
| 6 | phone | AUTHENTICATION RESPONSE: the 4 bytes that the card made of them |
| 7 | network | CIPHERING MODE COMMAND: A5/1 |
| 8 | phone | CIPHERING MODE COMPLETE, ciphered |
| 9 | network | LOCATION UPDATING ACCEPT with a TMSI |
| 10 | phone | TMSI REALLOCATION COMPLETE |
| 11 | network | MM INFORMATION: its name |
| 12 | network | CHANNEL RELEASE |

It takes 2.5 s of the phone's time. Meanwhile the slow channel carries system information of the types 5 and 6 one way and a MEASUREMENT
REPORT twice a second the other. The phone writes the key for the air and where it is to the card.

A second later it asks for a supplementary service: REGISTER with the operation interrogateSS for 0x21, call forwarding
unconditional, which would send all calls elsewhere. The network answers that it isn't provisioned (3GPP TS 23.011, 2.1.2.1), as it
has no such thing, and the phone doesn't ask again. While the network refused the service, the phone tried again every 20 s or so.

Also observed:

- **Rest.** The phone sleeps and listens to its own paging block, every second multiframe (0.47 s).
- **Called**, it answers with PAGING RESPONSE.
- **The bars** follow the level: five down to -92 dBm, four to -95, three to -98, two to -102, and one below that.
- **A weaker cell.** When its cell drops to -98 dBm the phone goes to the other one. As both are in one location area, it doesn't tell
  the network; called, it answers there.
- **Switched off**, it says IMSI DETACH INDICATION. Switched on again, it registers with its TMSI and the number of its key,
  so the network doesn't ask who it is.
- **Refused.** A card with another key gets AUTHENTICATION REJECT, one that the network doesn't know LOCATION UPDATING REJECT. The
  phone then shows "Emerg. call only".
- **Without a card** it stays on the cell and sends nothing.

### Messages

Two layers carry a short message, each with an answer of its own (24.011): the control layer (CP) says that it came over, the
relay layer (RP) that the other end has taken it. On `out/network.log` only the first has a name. Observed, `make sms` runs all but the last:

- **To the phone**: PAGING, then CP-DATA with the message, CP-ACK, CP-DATA with the phone's yes, CP-ACK. Several go over one
  connection.
- **From the phone**: CM SERVICE REQUEST, then the same the other way. For the next part of a long message the phone asks for the
  service again before it ends the last one, so that the connection stays (24.011 5.4); the network answers with CM SERVICE ACCEPT.
- **SAPI 3** has a link of its own on the SDCCH, as 24.011 2.2 has it while there is no traffic channel. The end that has something to send opens it.
- **The report** is wanted for a whole message, and of one in parts for the last one only.
- **The time** in a message that came is the phone's own when it came, not that of the network: item 0x26f is 0, and `0x08075730` then
  writes the phone's clock over it. With 1 the network's stays.
- **No room.** What the phone has no room for it puts on the SIM card. When that is full too, it shows "No space for new messages" and
  refuses with the cause 22. After one is deleted it says that it has room (RP-SMMA), and the network sends what waits.
- **Side by side.** A message comes in while the phone shows a question of the network.
- **Refused** by the network, a message goes to the drafts.

A message waits in the network while the phone is off or has no room, and comes when the phone registers or has room again.

`make sms` runs messages both ways, in parts and with reports, and the codes, and compares what the phone shows, what it has in
its storage and what the network got. `make cell`, a part of `make test`, runs these with a phone that has nothing of its owner, but for the switching off. It checks what
the phone sends, the bars, the name, the card and what the network has at the end; `--screens DIR` keeps the screens.

## What isn't real

- **The air.** Nothing gets lost, no bit is wrong, and every distance is 0. A level is one number for each cell, and it stays.
- **The cipher.** A5/1 isn't computed. A block carries which algorithm and key it was sent with, and who has others gets a broken one.
- **The capacity.** A cell has one channel with four SDCCHs. There are no traffic channels yet (#60), no hopping, no packet data and no cell broadcast.
- **The other subscribers.** Nobody answers a message, and none comes but those that you send.
- **Supplementary services** have a state, which is "not provisioned" for all, and can't be switched on. The network doesn't begin a USSD dialogue itself.
- **Handover** isn't there: a connection stays on its cell, however weak that is.
- **Time.** The network doesn't say what time it is, which would set the phone's clock.
