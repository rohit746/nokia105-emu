# Working on nokia105-emu

The goal and its phases are in issue #5; each task is an issue with a "Done
when". Work on one issue at a time and stop if an issue it depends on is open.

## Before you start

In a worktree, run `python3 tools/setup_worktree.py` first; add `--analysis`
when you need Ghidra. Done when it prints "is ready".

## Public and private

This repository is public and the firmware is not ours. Publish only what we
wrote: code, names, addresses, counts and notes.

- Firmware bytes, extracted resources, decompiled or disassembled listings, the
  Ghidra project, RAM dumps and the DSP program stay on this machine. That covers
  commits, PRs, issues, and briefs for reviewers on other providers.
- The dump holds its owner's messages, serial number and IMEI. Storage code is
  tested with synthetic data; screens that show identity stay out of PRs.
- Vendor source that leaked is off limits, as input too.

## Proof

- CI has no dump, so green CI proves only the unit tests. `make test` in your
  worktree, on the commit you want merged, is the proof that counts. Run
  `tools/setup_worktree.py` again right before it, to get a fresh reference.
- References are recorded by the owner, in the main checkout. If your change is
  meant to alter one, stop and ask, with the before and after.
- Each behaviour change needs a unit test that fails without it.
- A hardware claim cites the firmware address behind it and says **observed** or
  **inferred**. Read `docs/HARDWARE.md` before touching a device model, and
  update it with what you learn.

## Numbers

The progress numbers exist to be true, not high.

- One PR changes either how something is counted or what is counted.
- "Proven storage" needs the firmware code that shows reading back is right:
  `registers/README.md` says what counts and how to add a row.
- An L2 or L3 function (levels: issue #5) needs an address or trace as evidence.
- The reviewer re-derives a random tenth of the entries in a PR. One wrong entry
  returns the whole batch.

## Symbol ledger

Names live in this repository under `symbols/`, one CSV per module;
`symbols/README.md` has the format, and how `tools/ledger.py` moves names to and
from Ghidra. A firmware address you cite needs a row there (`tools/citations.py`
checks). Run `tools/ledger.py fmt` after a merge or rebase. Ghidra and REA are
views of it. REA forgets names when a session
closes, and reads an address that does not start a function as a file offset:
check that `selection.procedure_address` is the function you asked for.

To see which functions of a range are still below L2, run `tools/below_l2.py`
(README, "What is left below L2"). A new function of user gets the module of its
stretch in `docs/modules.csv` (docs/MODULES.md). `tools/veneers.py` writes `symbols/veneer.csv`;
don't edit it by hand.

Use Ghidra 12.1.4, the version REA is set to. Another version may convert the
project so that 12.1.4 can't open it. One Ghidra run at a time, across all
worktrees: `make tracks`, `make rebuild` and `tools/ledger.py` take a lock that
every worktree shares (`tools/headless.py`) and wait while another run holds it.
Under it a run may start several Ghidras of its own: `make tracks` builds side by
side, as many as the machine holds (`TRACKS_JOBS=1` for one at a time).
REA and Ghidra's window don't take it: don't analyse with them while it is held.

## Pull requests

- Branch from `origin/main`. PRs merge one at a time: rebase, then run `make
  test` again. Resolve `docs/progress.json` and `docs/tracks.json` conflicts by
  measuring (`make tracks` for the second), never by hand.
- Write "Closes #N" only when every "Done when" line holds.
- "Full send" merges its own PR, without waiting for the owner, once `make test`
  passed on the head commit, the four CI jobs are green on it, the branch is up to
  date and no review finding is open. "Full stop" leaves that PR open instead.
- Merge with a merge commit (`gh pr merge --merge`): GitHub signs it, while its
  rebase merge would drop the signatures.
- A check that hasn't run is not green. When CI doesn't start, look at
  githubstatus.com and wait. `main` is protected, and the owner's account could
  bypass it. Agents don't.
- Commits are GPG-signed. If signing fails, stop and ask for it.
- Commits, PRs and issues carry no model or tool attribution. This overrides
  skills that add one.

## The phone

The phone is the only reference device. Anything that runs on it needs the
owner's explicit yes for that action, and nothing is written to its flash
without a tested restore path.
