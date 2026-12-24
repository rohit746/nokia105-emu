# Registers proven to be storage

A register for which no device model exists reads back what was written to it.
For many that is right, and a model would add nothing. The rows here say which,
and what in the firmware shows it. They hold addresses and notes, nothing of the
firmware itself.

The [progress page](https://rohit746.github.io/nokia105-emu/) puts every register
that the firmware touches in one of four states: modelled, stubbed, proven
storage, or not yet looked at. The number that has to reach 100% is modelled plus
proven storage.

## Adding a row

One CSV per block, named like the block's module in `symbols/` (`clock.csv`,
`pmic.csv`), one line per register. A new block gets a new file. The first line is
`register,proof,reason`; the order of the others doesn't matter.

| Column | |
|---|---|
| `register` | `0x` and eight lower-case digits: the whole word, so the last digit is 0, 4, 8 or c. A PMIC register has its own address (`0x82001534`), not the ADI's. |
| `proof` | the functions, or other places in the firmware, that show it: addresses as in the ledger (`symbols/README.md`), with spaces between, `bootrom:` and the like included. Each needs a row there. |
| `reason` | one line: why these make reading back right, what is **observed** and what **inferred**. In quotes, if it has a comma. |

`make unit` fails on a row without an address or a reason, with an address that the
ledger doesn't have, for a register that is in two rows, or for one that a model
or stub handles. `make test` checks again against its new measurement, and doesn't
write `docs/progress.json` when a row is wrong. A register that no scenario
touches may have a row; it is not counted.

Then run `make test` and commit `docs/progress.json`. Two branches that add rows
merge without a conflict here. In `docs/progress.json` they may not: take either
side and run `make test` again.

When a register with a row gets a model, delete the row.

## What counts as a proof

All three of these, from the firmware's code:

1. **You know all the code that uses the register.** Search the main program and
   the three others (`bootrom`, `boot1`, `iram`), not only what ran. The address may be a
   base and an offset, a constant built from two instructions, an argument, or an
   entry of a table; PMIC registers go through `0x00015272` and `0x000152f2`.
2. **Every read wants what was written last.** One of these is so:
   - *the firmware asks back its own choice*, as the rate of the CPU's clock from
     the source it set (`0x8b00004c`);
   - *it changes some bits and keeps the rest*, as the source and the divider of a
     clock that share a register (`0x8d200038`);
   - *nothing reads it* (`0x87000018`).
3. **A write does nothing that the firmware can notice**: it starts no transfer
   or interrupt, and changes no status that some code waits for.

If a value matters to what the phone shows, plays, times or stores, it belongs in
a model that uses it, even if it reads back well: a size, a colour, a sound's rate.
The row says so when the model gets the same from somewhere else.

These are no proofs:

- Nothing went wrong, the scenarios pass, or the register looks unimportant.
- The runs never read it. Other code may.
- It reads back what was written in the emulator. Every register without a model
  does.

These look like storage and aren't:

- A register that sets or clears bits of another one: `0x20501080` and `0x20502080`
  switch clocks on and off (`0x0001d27a`, `0x0001d282`), and `0x0001fb20` reads
  which are on from `0x20500080`. `0x8b001000` and `0x8b002000` do the same for
  `0x8b000000`.
- Status, counters, FIFOs, bits that clear themselves or are cleared by writing 1.
- A register that is read before the firmware has written it, when the value
  matters: what it holds after power-on, or after a reset of its block, has to be
  known. A reset also takes back what was written.

The dump of registers after a crash (`0x00014a3c`) reads whole blocks, but only sends
them to a PC. It doesn't count as a read.
