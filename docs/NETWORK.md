# The made-up network

`--cell` puts a GSM network around the phone: two cells next to each other, which exist only in the
emulator. Nothing is transmitted and no operator is involved. With the made-up SIM card the unmodified
firmware finds a cell, registers, and shows the signal's bars and the network's name.

```sh
./run.sh --sim-card --cell              # the PIN is 1234
./run.sh --sim-card --cell -100         # the nearer cell at -100 dBm: two bars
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
empty paging blocks.

## In layers

| File | |
|---|---|
| `dsp.py` | frames of the phone: hands bursts and blocks between the ARM and what is in `Dsp.cells` ([DSP.md](DSP.md#a-cell)) |
| `cell.py` | layer 1 of the network: which block is in which frame, who has which channel, paging blocks (3GPP TS 45.002) |
| `lapdm.py` | layer 2: blocks that arrive whole, once and in order (3GPP TS 44.006) |
| `network.py` | layer 3: who is registered, and the procedures (3GPP TS 24.008, 44.018) |
| `gsm.py` | the messages of layer 3 as bytes |

`network.py` knows nothing of frames or of the DSP, and `cell.py` nothing of the ARM. What comes on top plugs in here:

- `network.services[protocol] = handler` takes the messages of calls, short messages or supplementary services; until
  somebody does, the network refuses these services with "service option not supported";
- `network.page(imsi, then)` calls a phone, and `then` gets the connection;
- `connection.send(message, sapi)`, with SAPI 3 for short messages, and `connection.release()`.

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
REPORT twice a second the other. The phone writes the key for the air and where it is to the card. Then it asks for a
supplementary service (CM SERVICE REQUEST), is refused, and tries again every 20 s or so.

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

`make cell`, a part of `make test`, runs these with a phone that has nothing of its owner, but for the switching off. It checks what
the phone sends, the bars, the name, the card and what the network has at the end; `--screens DIR` keeps the screens.

## What isn't real

- **The air.** Nothing gets lost, no bit is wrong, and every distance is 0. A level is one number for each cell, and it stays.
- **The cipher.** A5/1 isn't computed. A block carries which algorithm and key it was sent with, and who has others gets a broken one.
- **The capacity.** A cell has one channel with four SDCCHs. There are no traffic channels yet (#60), no hopping, no packet data and no cell broadcast.
- **Handover** isn't there: a connection stays on its cell, however weak that is.
- **Time.** The network doesn't say what time it is, which would set the phone's clock.
