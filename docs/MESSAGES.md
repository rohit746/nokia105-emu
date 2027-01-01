# ThreadX tasks and inter-task messages

Which task sends which signal to which in the Nokia 105 (TA-1423, SC6531E /
MOCOR) firmware. The phone's tasks talk through the
queues of its ThreadX kernel (docs/HARDWARE.md, "ThreadX"): every task has one, and a
message in it is the address of a signal. Two files hold the map:

- [`queues.csv`](queues.csv): every queue the firmware can create, the task that
  takes from it and the calls that create it.
- [`messages.csv`](messages.csv): a row for every queue, signal and sender, with
  the signal's name, the calls that send it and the functions it goes to.

`tools/messages.py trace` shows the messages of the emulator's runs, and
`tools/messages.py check` compares both files with those runs and with the
firmware. Only the number of a signal is ever read, never what it carries.

**Observed** in a row means that the runs show it: the scenarios of
`tests/regress.py` and seven of the extra runs of `tools/coverage.py`.
**Inferred** means read in the code only. The numbers, the calls and the queues
of inferred rows are exact as far as the code shows them; the sender is less
certain. It is the task that the signal names as its sender, and a task can call
a function that names another: when it was counted, 19 of 153 senders in the runs
were not the one named. `caller` means that the signal names whichever thread called.
The answers of the SIM toolkit (0x1104 to 0x1124) name T_P_MN, for one, though the
applications ask for them.

## How a signal travels

A signal is a header of 16 bytes and what it carries: the number at +0, the size
at +2, links at +4 and +8 for lists, and the sender's thread id at +0xc.

- **Sending:** every signal goes through `0x00019340` (observed: no other
  function calls the kernel's `0x04031be0`). It is called from 668 places, 14 of
  them in ARM code, and each is in `messages.csv` but two (below).
- **Taking:** a task waits in `0x00018c68`, or looks in `0x000193dc` without
  waiting, then frees the signal.
- **Numbers:** the high byte of a protocol task's signal is the thread id of the
  task that takes it: 0x51 is T_P_CC, 0x56 T_P_processMM, 0x1e T_P_RRC. T_P_MN,
  id 0x13, takes 0x11, 0x13 and 0x14. The small services count from 0, so their
  numbers mean something only together with the queue.
- **Setting aside:** the protocol tasks can keep a signal they can't handle yet
  in a list (`0x0405d1d6`) and try again after the next one.

**Timers are signals too.** `0x0405d240` starts a timer that keeps a signal and
sends it to a task when it runs out. Four tables give each timer its name and
signal, and the last two its time as well: mobility management (`0x082c4ac8`), radio resources (`0x040a5ce8`),
call control (`0x082c7c0c`, one signal for each of 7 calls) and short messages
(`0x082c7e04`).

**Services are the other way in.** A task registers a service with a number
(`0x040322a0`), others subscribe to its events (`0x04032452`), and `0x04032328`
calls a callback for every subscriber, which sends it a signal. The sender is the
thread that notifies.

| Service | Events from | Subscribers | Signals |
|---|---|---|---|
| 3 keypad | T_KPDSVR | T_P_APP | 0x0201, 0x0202 |
| 4 USB | T_USB_VBUS_HANDLER, T_USBSERVICE_HANDLER | T_P_APP | 0xa501 to 0xa50c, `0x0400f408` |
| 5 charger | CHGMNG_SRV | T_P_APP; AUDIO_HAL_TASK | 0xa401 to 0xa409, `0x0400f498`; 0x0008 |
| 6 time | T_TIMESVR | T_P_APP | 0x0902, 0x0903, 0x0905 |
| 7 network and SIM | T_P_MN | T_P_APP, T_P_ATC | 0xa101 to 0xa13b, `0x081f9020` |
| 8 calls | T_P_MN | T_P_APP, T_P_ATC | 0xa156 to 0xa180, `0x0807054a` |
| 10 SMS | T_P_MN | T_P_APP, T_P_ATC | 0xa19d to 0xa1b4, `0x08074712` |
| 11 cell broadcast | T_P_MN | T_P_APP | 0xa1b7 to 0xa1bc, `0x081f9716` |
| 12 supplementary services | T_P_MN | T_P_APP, T_P_ATC | 0xa1c0 to 0xa1d2, `0x081fc0ee` |
| 13 SIM toolkit | T_P_MN | T_P_APP | 0xa1d5 to 0xa1ff, `0x081fc43a` |
| 14 phone book | T_P_MN | T_P_APP | 0xa12b to 0xa153, `0x0807dbd8` |

Service 9 of T_P_MN and service 22 have no callback at all, so their events reach
nobody. The two calls without a row are callbacks nobody uses: that of service 2
(`0x0403f1d0`), which has no subscriber, and the keypad's own (`0x0403bed8`), as
every subscriber to the keypad gives one of its own.

## The protocol stack

[STACK.md](STACK.md) has each layer's states, timers and messages. Here is how they hang together.

T_P_MN stands between the applications and the GSM protocols. What one layer
asks of the next goes down as a request, and the answers come up:

```
T_P_APP, T_P_ATC
   |  requests 13c6-1407        ^  events a101-a1ff
T_P_MN ---------- 1601-1674 --> T_P_SIM          (answers 1102-1144, 1340-13b2)
   |              1424-142c --> T_P_NVSMS        (answers 1415-141d)
   |-- 510a-5119 --> T_P_CC     (1309-131e)
   |-- 4d07-4d09 --> T_P_SS     (1306-1308)
   |-- 4102-4105 --> T_P_SMR -- 420b-420f --> T_P_SMC
   |-- 561b-5623 --> T_P_processMM <-- 560e-5611 -- T_P_CC, T_P_SS, T_P_SMC
                        |  1e01-1e0a            ^  5601-560d
                     T_P_RRC
                        |  1201-1229            ^  1e13-1e38
                     T_P_RRA
                        |  0c01-0c36, 1b04-1b0b ^  1e13-1e27, 1241-124a
                     T_P_LAYER1, T_P_DL
```

T_P_RRA serves both SIMs. It passes most signals on under another number, from
the table at `0x0811d8a8`: a request 0x12nn for layer 1 becomes 0x0cnn, those
from 0x1224 to 0x122b become 0x1b04 to 0x1b0b for the data link, and the data
link's 0x1241 to 0x124a become 0x1e2f to 0x1e38 for T_P_RRC (the runs show it for
0x1201 to 0x1203, 0x1206, 0x1208, 0x1218 and 0x122b; the others are inferred).

Most of these tasks find the function for a signal in a table (`tools/messages.py`,
`TABLES`). T_P_MN looks most signals up twice, the second time by the state of
the call, the network or the SMS store (`BY_STATE`). Layer 1 and the calibration
have a function for each signal and state.

What the DSP says becomes a signal from 0x0c39 to 0x0c51; [DSP.md](DSP.md) has the messages behind them.

**Layer 1's nine states** (0 to 3 observed in the runs, which find no cell, the others
inferred; the state is at `0x042fc378`):
0 at rest, 1 started, 2 the first power sweep, 3 reading cells before one is
chosen, 4 idle, 5 idle with a power sweep, 6 idle and reading every block of the
common channel, 7 random access, 8 on a channel of its own. When the DSP needs
more frames it raises an interrupt (`0x0404a8a8`), which becomes `dsp_frames_ind`,
0x0c3d, and the state's function queues the next ones. While a computer
calibrates the phone, T_P_CALIBRATION runs in layer 1's place, with the same
thread id and ten states of its own: 0 at rest, 1 started, 2 a power sweep, 3 a
cell's system information, 4 access bursts, 5 receiving, 6 transmitting, 7 the
AFC, 8 the test without a call, 9 a list of measurements.

**The second SIM.** Eight queues end in `_2`. Their tasks run the same functions
as the first SIM's and take the same signals. No run creates them, as an
NV item says that there is one SIM (inferred, `0x081a4110`). The set-up
sends the second SIM's tasks their first signal all the same: with no such
thread the id is 0, which is T_CM, so six signals lie in Q_CM for good (observed).

## How radio resources works

T_P_RRC keeps everything about one SIM in one context, 0x5b44 bytes on its
stack (`0x04303c04`). A function gets each signal with that context, by the state
at its start, and answers 0 when it is done, 1 when the signal means nothing in
this state and 2 when it has to wait: then the task sets it aside and tries again
after the next one (`0x0405d358`). None of the runs above has a network, so all but the search for
a cell is inferred from the code here. With the made-up one ([NETWORK.md](NETWORK.md)) the phone goes through the states 1 to 3,
from CHAN_REQ to NORM_DEDICATED_MODE and back, and `tests/sessions/cell.txt` has the signals of these tasks from it.

| State | What | Substates, by the firmware's own names |
|---|---|---|
| 0 | off | |
| 1 | looking for a cell | POWER_SWEEP, WAIT_BSIC_BCCH_DECODE, WAIT_L1_RESYN, WAIT_BCCH_CAMP, NO_CELL |
| 2 | idle | NORM_IDLE_MODE, WAIT_BCCH_CAMP_RESEL |
| 3 | a connection | 18, from CHAN_REQ to NORM_DEDICATED_MODE and back to WAIT_BCCH_CAMP_IN_REL |
| 4 | packets | 11, from PACKET_CHAN_REQ on; nothing but its first is ever set |

- **Finding a cell:** measure all channels (0x1203), find the BSIC of the
  strongest six (0x1208), read who they are (0x1206), camp on the one that suits
  (0x1204). `0x0406e19e` takes each next step. Without a cell it goes on with BSICs until
  0x1218 ends the attempt, and measures again when `RR_RESTART_EXP_IND` comes (observed).
- **In idle** `0x04070fae` compares seven cells every second, and a search for
  other networks (`0x0406fdfa`) runs beside that.
- **A connection:** CHANNEL REQUEST (0x120a), the first channel (0x120c), the
  link (0x1224). An assignment or a handover holds the link back first (0x1226)
  and goes back to the old channel when the new one fails.
- **One radio for two SIMs:** when T_P_RRA gives it to one of them it tells the
  other's T_P_RRC (0x1e2e), which stops reading cells and goes on later.

## Queues that nobody reads

Fifteen tasks have a queue because every task gets one, and wait for something
else: event flags, a semaphore or a port. Nothing is sent to any of them but
Q_CM. `queues.csv` says so in `takes`.

## The names

- **In capitals:** the firmware's own, from the names it gives its timers
  (`RR_T3126_EXP_IND`), with spaces written as `_`.
- **In small letters:** ours, given by what the code that sends or handles the
  signal does. For call control the GSM message that causes it settles the name,
  for the SIM toolkit the command's type (`0x08138514`), and for supplementary
  services the operation's code.
- **Ending in the signal's number:** only its group is known. That is 341 of the
  1,285 pairs of queue and signal: most of them events of the network, SMS and
  the SIM toolkit.
- **`any`:** T_DIAG hands on whatever number a diagnostic tool on the serial port
  sends, to T_P_RRC, T_P_SIM or T_KPDSVR, and T_CM sends T_DIAG packets that
  aren't given a number.

A signal without a sender (`-`) has a handler, but no call was found that sends it.

## Every queue

Made by `tools/messages.py table`. The columns *Signals* and *Seen* count numbers:
all that are known, and those the runs show.

| Queue | Task that takes from it | Signals | Seen | Senders, observed | Senders, inferred |
|---|---|---|---|---|---|
| `Chng Freq Queue` | T_P_CHNG_FREQ | 1 |  |  | caller |
| `E` | E: nothing: takes requests from a list of its own |  |  |  |  |
| `Q_ASSI_WAV` | T_ASSI_WAV | 4 |  |  | T_ASSI_WAV, T_WAV, caller |
| `Q_AUDIO` | T_AUDIO | 37 | 10 | T_MIDI, T_P_APP, T_WAV | caller |
| `Q_AUDIO_HAL_TASK` | AUDIO_HAL_TASK | 2 | 2 | CHGMNG_SRV, SPRD_CODEC_TASK |  |
| `Q_AUD_DSP` | T_AUD_DSP | 5 |  |  | caller |
| `Q_AUD_Output` | T_AUD_Output: nothing: waits on event flags |  |  |  |  |
| `Q_AUD_decode` | T_AUD_decode: nothing: waits on event flags |  |  |  |  |
| `Q_AUD_encode` | T_AUD_encode: nothing: waits on event flags |  |  |  |  |
| `Q_CHGMNG_SRV` | CHGMNG_SRV | 6 | 4 | System Timer Thread, interrupt | caller |
| `Q_CM` | T_CM: nothing: reads a serial port | 6 | 6 | set-up |  |
| `Q_DIAG` | T_DIAG | 5 |  |  | T_CM, T_P_LAYER1 |
| `Q_EFS` | T_EFS | 1 | 1 | MMIPB_PB_TASK, T_P_APP, T_P_NVSMS, T_TIMESVR |  |
| `Q_FFS` | T_FFS: nothing: waits on event flags |  |  |  |  |
| `Q_IMGPROC_SCALE` | T_IMGPROC_SCALE | 1 |  |  | caller |
| `Q_ISP` | TASK_ISP_SERVICE | 4 | 4 | T_JPEG, T_P_APP, hisr1 |  |
| `Q_JPEG` | T_JPEG | 11 | 2 | T_JPEG_DECODER, hisr1 | caller, interrupt |
| `Q_JPEG_DECODER` | T_JPEG_DECODER | 2 | 1 | T_IMG_DEC | caller |
| `Q_KPDSVR` | T_KPDSVR | 4 | 2 | hisr2, interrupt | T_DIAG |
| `Q_LCD` | T_LCD: nothing: waits on a semaphore |  |  |  |  |
| `Q_LVVE` | T_LVVE | 5 |  |  | caller |
| `Q_MIDI` | T_MIDI: nothing: waits on event flags |  |  |  |  |
| `Q_MMIPB_PB_TASK` | MMIPB_PB_TASK | 4 | 2 | T_P_APP | caller |
| `Q_PGA_ADJ_TASK` | PGA_ADJ_TASK | 2 |  |  | caller |
| `Q_P_APP` | T_P_APP | 218 | 27 | CHGMNG_SRV, MMIPB_PB_TASK, System Timer Thread, T_AUDIO, T_KPDSVR, T_P_MN, T_TIMESVR | T_P_APP, T_P_APP_FILE_TASK, T_P_LAYER1, T_USBSERVICE_HANDLER, T_USB_VBUS_HANDLER, caller |
| `Q_P_APP_FILE_TASK` | T_P_APP_FILE_TASK | 18 |  |  | T_P_APP |
| `Q_P_ATC` | T_P_ATC | 118 | 14 | T_P_MN | System Timer Thread, caller |
| `Q_P_CALIBRATION` | T_P_CALIBRATION | 34 |  |  | T_DIAG, T_P_LAYER1, T_P_RRC, interrupt |
| `Q_P_CC` | T_P_CC | 87 | 3 | T_P_MN, set-up | System Timer Thread, T_P_processMM |
| `Q_P_CC_2` | T_P_CC_2: as Q_P_CC |  |  |  |  |
| `Q_P_DL` | T_P_DL | 13 | 1 | T_P_RRA | System Timer Thread, T_P_LAYER1 |
| `Q_P_LAYER1` | T_P_LAYER1 | 86 | 11 | T_P_APP, T_P_LAYER1, T_P_RRA, interrupt | T_P_RRC, T_P_SCT, caller |
| `Q_P_MN` | T_P_MN | 254 | 20 | T_P_APP, T_P_CC, T_P_NVSMS, T_P_SIM, T_P_processMM | System Timer Thread, T_P_MN, T_P_RRA, T_P_RRC, T_P_SMR, T_P_SS, caller |
| `Q_P_MN_2` | T_P_MN_2: as Q_P_MN |  |  |  |  |
| `Q_P_NVSMS` | T_P_NVSMS | 7 | 4 | T_P_APP, T_P_MN |  |
| `Q_P_RRA` | T_P_RRA | 80 | 11 | System Timer Thread, T_P_LAYER1, T_P_RRC | T_P_DL, T_P_MN |
| `Q_P_RRC` | T_P_RRC | 83 | 9 | System Timer Thread, T_P_RRA, T_P_processMM, set-up | T_DIAG, T_P_MN, caller |
| `Q_P_RRC_2` | T_P_RRC_2: as Q_P_RRC |  |  |  |  |
| `Q_P_SCT` | T_P_SCT | 5 |  |  | T_P_LAYER1, T_P_processMM |
| `Q_P_SIM` | T_P_SIM | 55 | 5 | System Timer Thread, T_P_APP, T_P_MN | T_DIAG, T_P_ATC, T_P_SIM, T_P_processMM, caller |
| `Q_P_SIM_2` | T_P_SIM_2: as Q_P_SIM |  |  |  |  |
| `Q_P_SMC` | T_P_SMC | 16 | 1 | set-up | System Timer Thread, T_P_SMR, T_P_processMM |
| `Q_P_SMC_2` | T_P_SMC_2: as Q_P_SMC |  |  |  |  |
| `Q_P_SMR` | T_P_SMR | 12 | 1 | set-up | System Timer Thread, T_P_MN, T_P_SMC, T_P_SMR |
| `Q_P_SMR_2` | T_P_SMR_2: as Q_P_SMR |  |  |  |  |
| `Q_P_SS` | T_P_SS | 9 | 1 | set-up | T_P_MN, T_P_processMM |
| `Q_P_SS_2` | T_P_SS_2: as Q_P_SS |  |  |  |  |
| `Q_P_processMM` | T_P_processMM | 48 | 10 | T_P_CC, T_P_MN, T_P_RRC, set-up | System Timer Thread, T_P_SCT, T_P_SIM, T_P_SMC, T_P_SS |
| `Q_P_processMM_2` | T_P_processMM_2: as Q_P_processMM |  |  |  |  |
| `Q_SPRD_CODEC_TASK` | SPRD_CODEC_TASK | 1 | 1 | System Timer Thread, T_AUDIO, T_P_APP, hisr2 |  |
| `Q_SX_UDC_SRV` | T_SX_UDC_SRV | 6 |  |  | interrupt |
| `Q_TIMESVR` | T_TIMESVR | 4 | 2 | hisr2 | T_TIMESVR |
| `Q_UBOT` | T_UBOT_MAIN_HANDLER | 3 |  |  | caller |
| `Q_UCOM` | T_UCOM_MAIN_HANDLER | 2 |  |  | caller |
| `Q_USB` | T_USBSERVICE_HANDLER | 6 |  |  | caller |
| `Q_VBUS` | T_USB_VBUS_HANDLER | 3 | 2 | interrupt | T_SX_UDC_SRV, caller |
| `Q_WAV` | T_WAV | 8 | 4 | T_AUDIO, T_WAV |  |
| `Q_aud_demux` | T_aud_demux: nothing: waits on event flags |  |  |  |  |
| `Q_aud_mux` | T_aud_mux: nothing: waits on event flags |  |  |  |  |
| `Q_esd_TASK` | esd_TASK | 2 | 1 | System Timer Thread | caller |
| `RECORD_DEBUG_DATA_QUEUE` | RECORD_DEBUG_DATA_PROCESS | 1 |  |  | caller |
| `RTOS_Manage_Queue` | RTOS_Manage | 2 | 1 | System Timer Thread | caller |
| `SCM_QUEUE` | SCM_TASK: nothing: waits on event flags |  |  |  |  |
| `T_BMP_DEC_QUEUE` | T_BMP_DEC | 1 |  |  | caller |
| `T_GIF_DEC_QUEUE` | T_GIF_DEC | 1 |  |  | caller |
| `T_IMG_DEC_QUEUE` | T_IMG_DEC | 1 | 1 | T_P_APP | caller |
| `VOICE_DOWNLINK_QUEUE` | VOICE_DOWNLINK_PROCESS | 1 |  |  | caller |
| `dsp_codec_upload_queue` | dsp_codec_upload_thread: nothing: watches a buffer |  |  |  |  |
| `hisr0x51` | hisr0: nothing: waits on a semaphore |  |  |  |  |
| `hisr0x52` | hisr1: nothing: waits on a semaphore |  |  |  |  |
| `hisr0x53` | hisr2: nothing: waits on a semaphore |  |  |  |  |
