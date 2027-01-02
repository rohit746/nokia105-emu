# The protocol stack, layer by layer

What each layer between the phone's applications and its radio does: its states, its timers and the
messages it takes and sends. The code is ten modules of `user` (docs/MODULES.md), 2,222 functions, and
every one of them has its purpose and its signature in `symbols/`.

[MESSAGES.md](MESSAGES.md) has the tasks, the queues and every signal by number, and
[NETWORK.md](NETWORK.md) the made-up network that the runs use. Names of states and timers in capitals
are the firmware's own. The clauses are those of the 3GPP's specifications, in the form `24.008 11.2.1`.

**Observed** means that a run on the made-up network shows it, **inferred** that it was read in the code.
Times are in the firmware as they stand here, whether or not a run waited for them.

| Layer | Module | Task | It is asked for | Standard |
|---|---|---|---|---|
| network layer for the applications | `mn`, `network` | T_P_MN | calls, the network, the SIM | |
| call control | `cc` | T_P_CC | a call | 24.008 5 |
| supplementary services | `ss` | T_P_MN, T_P_SS | diverts, barring, codes | 24.010, 24.080 |
| short messages | `sms` | T_P_MN, T_P_SMR, T_P_SMC | a message | 23.040, 24.011 |
| cell broadcast | `cbs` | T_P_MN | messages to everybody in a cell | 23.041, 44.012 |
| mobility | `mm` | T_P_processMM | a connection, and being known to the network | 24.008 4, 23.122 |
| radio resources | `rrc`, `rr` | T_P_RRC, T_P_RRA | a cell and a channel | 44.018, 43.022, 45.008 |
| data link | `dl` | T_P_DL | a message that arrives whole | 44.006 |

One message takes this way: T_P_MN asks a layer, that layer asks mobility for a connection, mobility asks
radio resources for a channel, and the data link opens on it with the first message in its first block.
From then on messages go down and up through the same tasks. When the last one is done the network
releases the channel.

## Network layer: `mn` and `network`

T_P_MN keeps a state for each SIM at `0x04303540` and looks most signals up by it (`0x081f49f4`).

| State | Name | |
|---:|---|---|
| 0 | | off |
| 1 | | the SIM is on, the network is off, as in flight mode |
| 2 | MN_PHONE_NO_SIM | no SIM, or one that isn't ready yet |
| 3 | | a SIM that can't be used: blocked, or refused by the network |
| 4 | | searching |
| 5 | MN_PHONE_NO_CELL | no cell |
| 6 | MN_PHONE_CAMPED_ON | a cell for emergency calls only |
| 7 | MN_PHONE_NORMAL_SERVICE | registered |
| 8 | | switching off: waits until the phone has left the network |

- **Switching on** (observed): 0x13d8 switches the SIM on, 0x1355 says whether it wants a PIN, 0x1345 brings
  what it holds. Then T_P_MN checks the phone's locks (`0x081f674c`), reads the SIM's other files one by one
  (`0x081f4c5c`), takes the home networks off the forbidden list and has mobility search (`0x081f5428`).
- **The answer** (observed): 0x1332 with the network, the area and the service, which becomes a state
  (`0x081f5e18`) and the event 0x700 for the applications (`0x081f5278`). It is roaming unless the network is
  the SIM's, one of its equivalent ones, or one of two pairs of networks that the code counts as one (`0x081f695a`).
- **Refused:** 0x1330. When the network doesn't accept the SIM the state is 3, else 6 (observed: both cards that
  the made-up network refuses).
- **The list of networks** goes to the user in the order of 23.122 4.4.3.1.2: home, the user's, the operator's, the rest
  (`0x081f59d0`).
- **The SIM asks for a refresh** in six ways (51.014 6.4.7, signals 0x139b to 0x139e, 0x13a1, 0x13a2). With another IMSI
  the phone leaves the network first, and the last one brings networks that the SIM prefers from now on.

**Calls.** Each SIM has seven records of 0x110 bytes (`0x080710aa`), with a state at +4: 0 none, 1 going out,
2 active, 3 coming in, 4 accepted, 5 changing between speech and data, 6 ending. At +8 is the hold state (1 asked for, 2 on hold,
3 to be taken back) and at +0xc the conference (1 joining, 2 in it, 3 leaving).

- A second call that comes in is refused as busy (cause 17) while the first isn't settled or call waiting is off, and one that
  the phone can't take with the cause 88 (`0x08071d9a`).
- A call that fails is dialled once more after 11 s, unless it is an emergency call (`0x08071680`).
- A conference works through a FACILITY with the operations 121 to 124, split, retrieve, hold and build (24.084), and gets 15 s for
  each (MN_MPTY_EXP_IND, `0x08072854`).
- Keys pressed during a call wait in a queue, as the network has to start and stop each tone before the next (`0x080729b2`, observed).

`network` has what the applications call to ask for all this, the lists of networks and areas, the names of networks, and the
clock that the network sets.

## Call control: `cc`

Seven calls for each SIM. The states are those of 24.008 5.1.2, under numbers of its own (names at `0x082c4948`):

| State | Name | | State | Name |
|---:|---|---|---:|---|
| 0 | CC_NULL | | 9 | MT_CALL_CNF |
| 1 | CALL_INITIATED | | 10 | ACTIVE |
| 2 | MM_CONN_PENDING | | 11 | DISC_REQ |
| 3 | MO_CALL_PROCEEDING | | 12 | DISC_IND |
| 4 | CALL_DELIVERED | | 0x13 | REL_REQ |
| 6 | CALL_PRESENT | | 0x1a | MO_MODIFY |
| 7 | CALL_RECEIVED | | 0x1b | MT_MODIFY |
| 8 | CONN_REQ | | 0x50 | CALL_REEST |

- **A call out** (observed): 0, 2, 1, 3, 4, 10, with the messages SETUP, CALL PROCEEDING, ALERTING, CONNECT, CONNECT ACKNOWLEDGE.
- **A call in** (observed): 0, 6, 9, 7, 8, 10, with SETUP, CALL CONFIRMED, ALERTING, CONNECT, CONNECT ACKNOWLEDGE.
- **The end** (observed): DISCONNECT, RELEASE, RELEASE COMPLETE, through 11 and 0x13 from this side, or 12 and 0x13 from the other.
- **0x50** is a call whose radio connection was lost: it waits for mobility to get it back (24.008 5.5.4).

| Timer | Time | For |
|---|---:|---|
| T303, T305, T308, T310, T313, T323 | 30 s | as in 24.008 11.3; T323 also runs when the network asks for the change |
| THOLD_OR_RETRIEVE | 30 s | the answer to HOLD and RETRIEVE |
| T336, T337 | 10 s | the answer to START DTMF and STOP DTMF |

## Supplementary services: `ss`

Two halves. In T_P_MN the requests of the applications become operations of 24.080, and its answers become events. T_P_SS only carries
them, in up to eight transactions of its own.

| Operations | |
|---|---|
| 10 to 14 | registerSS, eraseSS, activateSS, deactivateSS, interrogateSS |
| 16 | notifySS: what the network says about a service |
| 17, 18, 19 | registerPassword, getPassword, the old codes of phase 1 |
| 59, 60, 61 | codes, both ways (USSD, 24.090) |
| 117 to 126 | services within a call: conference, charge, transfer |

- **Messages:** REGISTER, FACILITY, RELEASE COMPLETE (24.010). Observed: interrogateSS after registering, and codes with a question back.
- **Timers:** 25 s for an answer, 600 s for codes and passwords, as the user may take long. A request that failed because the connection
  didn't come about is tried once more after 5 s.
- When the network answers a request about call waiting with the error 16 the phone keeps the setting itself, and refuses
  the second call on its own.

## Short messages: `sms`

Three layers, as in 24.011: the messages themselves and their store in T_P_MN, the relay layer SMR, and the control layer SMC.

**In T_P_MN** a SIM is off (0), at rest (1), sending (2), receiving (3) or both (4). A message in the store is read (1), unread (2), a draft (3),
sent (4), sent with a report wanted (5), reported (6, 7), or is itself a report (8, 9).

| Layer | Sending | Receiving |
|---|---|---|
| SMR | 1 at rest, 2 waits for RP-ACK, 3 waits to try again | 1 at rest, 2 waits for the store's answer |
| SMC | 0 at rest, 1 waits for a connection, 3 waits for CP-ACK, 4 connected | 0 at rest, 1, 2 the same way |

| Timer | Time | For |
|---|---:|---|
| SMR_MO_TR1M | 43 s | RP-ACK |
| SMR_MO_TRAM | 30 s | the wait before "there is room again" is sent once more |
| SMR_MT_TR2M | 15 s | the phone's own answer |
| SMC_MO_TC1M, SMC_MT_TC1M | 19 s | CP-ACK |
| SMC_MO_TCCM | 19 s | nothing was found in these layers that starts it |
| SMC_MO_TCCM_CMMS | 4 s | the next message over the same connection |

A message that couldn't be sent is tried again after 2 s, up to five times, or after 11.5 s, twice, by the cause. Observed: messages both
ways, in parts and with reports.

## Cell broadcast: `cbs`

It listens when the applications or the SIM want channels. A message is four blocks of 22 bytes, each with a function of its own (`0x043036a0`).
Up to 15 pages are kept until all are there, and the last ten messages of a channel are remembered, so each is shown once: a message counts as new
with another code, another place by its geographical scope, or a newer update number (23.041 9.4.1.2). A schedule message (44.012 3.5)
lets layer 1 sleep through the messages that nobody wants. There are no timers.

The made-up network has no broadcast channel, so only switching it on and off was observed.

## Mobility: `mm`

Two states at once: what the phone is to the network, and which procedure runs.

| Idle state | Name | Procedure | |
|---:|---|---:|---|
| 0 | MM_NULL, WAIT_FOR_SIM_DATA | 0 | none |
| 1 | WAIT_FOR_CAMP | 1 | an update |
| 2 | IDLE_NORMAL_SERVICE | 2 | a connection |
| 3 | IDLE_ATTEMP_LU | 3 | a detach |
| 4 | LIMITED_SERVICE | | |
| 5 | NO_SIM | | |
| 6 | NO_CELL | | |

| Procedure | States |
|---|---|
| update | WAIT_FOR_RR_CONNECTION_LU, LOC_UPD_INITIATED, WAIT_FOR_NETWORK_COMMAND, WAIT_FOR_RR_RELEASE_REJ |
| connection | 0 WAIT_FOR_RR_CONNECTION_MM, 1 MT_WAIT_FOR_CONNECTION, 2 WAIT_FOR_OUTGOING_MM, 3 MM_CONNECTION_ACTIVE, 4 WAIT_ADDITIONAL_MM_CONNECTION, 5 PROCESS_CM_SERVICE_PROMPT (nothing enters it), 6 WAIT_CM_RESPONSE_REEST, 7 WAIT_RR_REEST, 8 WAIT_FOR_RR_RELEASE |
| detach | WAIT_FOR_RR_CONNECTION_DETACH, WAIT_FOR_RR_RELEASE_DETACH, WAIT_RR_ACT_IND_DETACH |

- **Registering** (observed): LOCATION UPDATING REQUEST, AUTHENTICATION REQUEST and RESPONSE, LOCATION UPDATING ACCEPT,
  TMSI REALLOCATION COMPLETE, and MM INFORMATION with the name.
- **A connection** (observed): CM SERVICE REQUEST, or PAGING RESPONSE when called.
- **Off** (observed): IMSI DETACH INDICATION.

| Timer | Time | For |
|---|---:|---|
| T3210 | 20 s | the answer to an update (24.008 11.2) |
| T3211 | 15 s | the next try of an update that failed |
| T3212 | n x 6 min | the update from time to time, as the cell says |
| T3213 | 4 s | the next try after no channel came |
| T3214, T3216 | 20 s, 15 s | authentication that the SIM finds wrong |
| T3220 | 5 s | the detach |
| T3230 | 15 s | the answer to CM SERVICE REQUEST |
| T3240 | 10 s | the network's release |
| THPLMN | 2 min, then n x 6 min | the search for the home network from abroad |
| THPLMN_REG | 30 s | the same, when it can't search now |
| TACC_BAR, TACC_REJ | 5 s, 3 s | the cell is closed, or refused a channel; the network can give another time |
| TLIMIT_SEARCH_PLMN, TLU_ACC_RETRY | 60 s | the next search and the next update |
| TNETWORK_FAIL_WAIT | 5 s | after a failure of the network |

The table of timers (`0x082c4ac8`) has the names and the signals only. The times are given where a timer is started.

## Radio resources: `rrc` and `rr`

T_P_RRC decides, T_P_RRA stands between it and layer 1. The states of T_P_RRC are in
[MESSAGES.md](MESSAGES.md#how-radio-resources-works). Its state machine lies in the core, and these two modules are what it calls:
`rrc` has the cells, `rr` the messages of 44.018 and T_P_RRA.

**T_P_RRA** keeps a state for each SIM (`0x04370980`): 0 off, 1 started, 2 measuring, 3 on a cell, 4 on a channel. Layer 1 has two places,
one for each SIM, and when one is on a channel the other waits.

**Seven cells** are known at once, in records of 0x48c bytes: channel, colours, level, the system information that was read, and how good the
cell is, which one function counts for all (`0x0824d9fa`):

| Rating | |
|---:|---|
| 0 | can't be used: barred, looks false, or too weak for a forbidden one |
| 2 | emergency calls only: a forbidden network or area |
| 3 | only if nothing better comes: too weak, failed lately, or of low priority |
| 4 | fits |

- **The search** (observed, `0x0824c200`): after a sweep of all channels it tries the channels of an operator that the firmware has a list for, those
  that the phone has kept of its network, the strongest, and two of each network seen lately. For one operator, 334 20,
  the list has 24 channels (`0x082021a4`).
- **Which blocks to read:** a cell sends each system information in certain frames (45.002 6.3.1.3), so the phone asks layer 1 for just those that are
  missing (`0x0824e4a6`) and gives a block up after four tries.
- **C1 and C2** (observed, `0x082703cc`, `0x0827042a`) are those of 45.008 6.4. A cell must win more than five comparisons in a row, a second apart. Going to another
  area costs what the cell asks for, going back within 15 s 5 dB more, and the cell just left is out for 6 s (`0x08270680`).
- **A cell that fails** five times is no good for ten minutes (`0x0824f520`).
- **Two exceptions** are in the code for networks of China: in 460 00 a very large offset brings a cell nothing, and one cell of 460 01 gets 10 dB less (`0x082704e2`).
- **Cells that look false** (inferred, `0x08201908`): in country 460 the phone can mark a cell that wants an update every six minutes or never, one with the
  number 10 and no packet data, or one with the number 10, an offset of 98 dB or more and an old network; anywhere, a cell with an empty list of neighbours.
  A marked cell isn't used. The check is behind a switch that no run has on.
- **Paging** (observed): which block is the phone's follows from the IMSI (`0x08200874`). When the network repeats its pages the phone learns how often and has layer 1 leave
  the repeats out (`0x0824f7fa`).

**The messages** (`rr`), each with one function that reads or makes it, by clause 9.1 of 44.018:

| From the network | To the network |
|---|---|
| SYSTEM INFORMATION 1, 2, 2bis, 2ter, 3, 4, 5, 5bis, 5ter, 6, 13 | CHANNEL REQUEST |
| PAGING REQUEST 1, 2, 3 | PAGING RESPONSE |
| IMMEDIATE ASSIGNMENT, its EXTENDED and its REJECT | CIPHERING MODE COMPLETE |
| ASSIGNMENT COMMAND, HANDOVER COMMAND, PHYSICAL INFORMATION | ASSIGNMENT COMPLETE and FAILURE, HANDOVER COMPLETE and FAILURE |
| CHANNEL MODE MODIFY, FREQUENCY REDEFINITION | CHANNEL MODE MODIFY ACKNOWLEDGE |
| CIPHERING MODE COMMAND, CHANNEL RELEASE, MEASUREMENT INFORMATION | MEASUREMENT REPORT, ENHANCED MEASUREMENT REPORT, RR STATUS |

A message that can't be read gets a cause of 10.5.2.31: 96 and 100 for what is missing or wrong in it, 101 for hopping without the cell's channels, 111
for what the standard rules out. 9 is a mode and 10 a channel that the phone doesn't have.

| Timer | Time | For |
|---|---:|---|
| RR_T3126 | as long as the cell's settings say | the answer to the last CHANNEL REQUEST: (T + 2 S) slots and 500 ms (`0x08200930`) |
| RR_T3122 | what the network says | the next request after IMMEDIATE ASSIGNMENT REJECT; an emergency call doesn't wait |
| RR_T3124 | 675 or 320 ms | PHYSICAL INFORMATION in a handover |
| RR_T3110 | 2 s | the release of the link |
| RR_RESTART | 1, 3 or 30 s | the next search when there is no cell; 30 s after 20 tries |
| RR_RESEL | 1 s | comparing the cells |
| RR_UPDATE | 2 s | reading the neighbours again, each every five minutes |
| RR_DELAY | 2 s | reading one cell to go to |
| RR_SI13_DECODE, RR_SCELL_SI | 30 s, later 10 min; 2 or 8 s | reading the cell in use again, and how long that may take |
| RR_PLMN_DET | 10 s, later 60 s | the search for the home network, and for the list |
| RR_C1_LOW_PWRSWEEP | 60 or 10 s | the search for a stronger cell |
| RR_FAST_PLMN_CHECK | 8 or 4 s | the quick search after a loss |
| RR_TRAFFIC_PERIOD | 10 s | the other SIM has the radio |

T_P_RRA has six of its own: 10 s for a BSIC, 4 s and 6 s for random access, 15 s for a sweep, 6 s in which a search isn't disturbed, and 4.5 s
in which a lost call comes first.

## Data link: `dl`

LAPDm of 44.006, for the services 0 (signalling) and 3 (short messages), on the channel and on the slow channel beside it.

States, with names at `0x08138c98`: NULL, IDLE, ESTABLISHED, ESTABLISHING_IDLE, ESTABLISHING_SUSPENDED, SUSPENDED, RELEASING, POST_DISC. SUSPENDED is for
assignment and handover: the link holds its messages back until the new channel is there, or the old one again.

| Channel | T200 | Repeats (N200) |
|---|---:|---:|
| signalling | 221 ms, 235 for service 3 | 23 |
| full rate | 166 ms | 34 |
| half rate | 179 ms | 29 |
| slow | 1,679 ms | 5 |

Opening a link gives up after 5 repeats. Observed: opening with a message in the first block, information both ways, more than one block, release.
T200 never ran out, as no block is lost on the made-up radio.

## What the made-up network can't drive

What no run shows, and so is mostly at L2, read in the code only:

| What | Why not |
|---|---|
| handover, going back to the old channel, FREQUENCY REDEFINITION | both cells belong to one network that never moves a connection |
| hopping | each cell has one channel |
| losing the connection in a call, and getting it back | the radio doesn't fail, so T200 and most other timers never run out |
| lost, wrong or unknown messages | the network says nothing wrong |
| hold, a second call, conferences, MODIFY | `callcontrol.py` has one other party at a time |
| services that the network begins, diverts, barring, passwords, charges, caller's names, user groups | `ussd.py` answers codes and turns the other services down |
| refusals by their cause (24.008 annex G) | only a card with a wrong key and one that is unknown are refused |
| other networks: roaming, equivalent and forbidden ones, the list to choose from with more than one | one network, 001 01 |
| cell broadcast | no such channel |
| packet data | the phone has none: the requests for it are refused |
| time, time zone and emergency numbers from the network | it only sends its name |
| emergency calls | the network takes them, but no scenario makes one |
| the SIM's part: control of calls, messages for the card, refresh | the made-up card has no toolkit for it |
| the second SIM | an item of the storage says that there is one |
| signals with a handler that nothing was found to send | `-` in `messages.csv` |

A second call with hold, and a connection that is lost, would bring the most functions to L3.

## How the functions were read

Each function was read in the decompiler's output, with the standard beside it where it makes or reads a message. `tools/stack_runs.py` runs the scenarios that use the network
and notes for each function how often it ran, what it returned and what it called. A function is at L3 when such a run shows
what its row says, and the row names the scenario; the rest of its text still comes from the code.
